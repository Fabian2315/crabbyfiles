//! Leap-16 OpenPGP surface completion: the parts Leap-15
//! named as owed around the (real) packet engine in
//! [`crate::openpgp`].
//!
//! - **Autocrypt peer-key harvesting on receipt.** Stored
//!   messages now keep their raw `Autocrypt:` /
//!   `Autocrypt-Gossip:` header values (`Message::autocrypt`),
//!   and [`harvest_message`] validates and imports peer keys
//!   from them: the header `addr` must match the message
//!   `From` (gossip: a To/Cc recipient), secret material in
//!   keydata is refused, the key must carry a user ID for
//!   that address and a usable encryption component, and the
//!   import is always *unverified* — harvesting never upgrades
//!   trust and never overwrites an own key. Peer state
//!   (last-seen, prefer-encrypt) is tracked separately in
//!   [`AutocryptPeers`] with a text persistence form, and
//!   [`encryption_recommendation`] implements the Autocrypt
//!   Level 1 recommendation table honestly (a recommendation,
//!   never silent auto-encryption).
//! - **Compose PGP/MIME.** [`build_compose_pgp_mime`] wraps
//!   the draft body *and its attachments* as the inner MIME
//!   part, then signs (`multipart/signed`) or encrypts
//!   (`multipart/encrypted`, sign-then-encrypt when asked)
//!   via the RFC 3156 builders. Inline armor stays available
//!   as the explicit alternative, not the only path.
//! - **Key-management dialog model.** [`key_rows`] +
//!   [`KeyManager`] are the pure state/view-model behind the
//!   GUI dialog: list, select, verify/unverify, remove (with
//!   confirmation; own keys need a stronger confirm), export
//!   public key. The dialog itself lives in `main.rs`.
//! - **Keyserver / WKD, honestly gated (Leap-17: fetch
//!   wired).** URL construction (WKD advanced + direct,
//!   z-base-32 of SHA-1(local part); HKP/VKS keyserver
//!   queries), response parsing (HKP machine-readable
//!   index), validation of a fetched key against the query
//!   (fingerprint or address must match, secret material
//!   refused, import unverified), and the HTTPS fetch itself
//!   ([`HttpsKeyFetchTransport`] over the foundation TLS
//!   client, bounded redirects/size, WKD-advanced ->
//!   WKD-direct -> keyserver fallback) are real. The gate is
//!   unchanged: a lookup leaks who you are about to write
//!   to, so [`fetch_key_lookup`] refuses unless the plan is
//!   user-confirmed, and nothing fetches automatically on
//!   compose or receipt.
//! - **Leap-17 completions.** Own mutual-preference toggle
//!   state ([`AutocryptPreference`], persisted, off by
//!   default), a harvest watermark ([`HarvestWatermark`]) so
//!   receipt sweeps skip already-harvested messages instead
//!   of re-importing the whole store, dialog paging
//!   ([`KeyPager`]), and the generate/import/lookup form
//!   model ([`KeyFormState`]) behind the key dialog.
//! - **Leap-18 trust/verification UX.** Verifying a peer key
//!   is no longer a one-click trust upgrade: [`KeyAction::Verify`]
//!   opens a [`VerifyCeremony`] that requires the user to type
//!   or paste the fingerprint they checked out of band, pick
//!   how they checked it ([`VerificationMethod`]), and
//!   explicitly acknowledge the check. Only an exact
//!   full-fingerprint match marks the key verified, and the
//!   ceremony records provenance in [`TrustRecords`]
//!   (when/how, plus a user-ID/email snapshot) persisted next
//!   to the keyring. Revoked, expired, self-signature-invalid
//!   and own keys cannot be verified; a verified key that
//!   later expires, is revoked, or gains new user IDs is
//!   reported as stale by [`effective_trust`] instead of
//!   silently keeping a clean "verified" badge. Harvest,
//!   import and WKD/keyserver fetch still never create a
//!   trust record.

use crate::openpgp::{
    build_encrypted_mime, build_signed_mime, export_public_key, fingerprint_grouped, generate_key,
    parse_autocrypt_header, parse_keys, protect_key, EncryptOptions, KeyTrust, Keyring, PgpError,
    PgpKey, PgpResult,
};
use crate::{base64_encode, Attachment, Message};

/// Most Autocrypt peers tracked.
pub const MAX_AUTOCRYPT_PEERS: usize = 4_096;
/// A peer header older than this (relative to the newest
/// seen) no longer downgrades prefer-encrypt state.
pub const AUTOCRYPT_STALE_SECS: i64 = 35 * 24 * 3600;

// ------------------------------------------------------------ peer state

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptPeer {
    pub addr: String,
    pub fingerprint: String,
    pub prefer_encrypt: bool,
    /// Message date of the newest header seen from this peer.
    pub last_seen_unix: i64,
    /// True when the key arrived via Autocrypt-Gossip (a Cc'd
    /// peer on someone else's encrypted mail) rather than
    /// directly from the peer.
    pub via_gossip: bool,
}

/// Autocrypt peer state, persisted as text next to the
/// keyring. Key material itself lives in the keyring; this
/// is only the per-address header state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutocryptPeers {
    pub peers: Vec<AutocryptPeer>,
}

impl AutocryptPeers {
    pub fn new() -> AutocryptPeers {
        AutocryptPeers::default()
    }
    pub fn peer(&self, addr: &str) -> Option<&AutocryptPeer> {
        let want = addr.trim().to_ascii_lowercase();
        self.peers.iter().find(|p| p.addr == want)
    }
    fn upsert(&mut self, peer: AutocryptPeer) {
        if let Some(existing) = self.peers.iter_mut().find(|p| p.addr == peer.addr) {
            // An older message must not roll back newer state
            // (out-of-order sync, replayed mail).
            if peer.last_seen_unix >= existing.last_seen_unix {
                *existing = peer;
            }
        } else if self.peers.len() < MAX_AUTOCRYPT_PEERS {
            self.peers.push(peer);
        }
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-mail autocrypt peers v1\n");
        for p in &self.peers {
            out.push_str(&format!(
                "peer {} {} prefer={} seen={} gossip={}\n",
                p.addr,
                p.fingerprint,
                if p.prefer_encrypt { "mutual" } else { "nopref" },
                p.last_seen_unix,
                if p.via_gossip { 1 } else { 0 },
            ));
        }
        out
    }
    pub fn deserialize(text: &str) -> AutocryptPeers {
        let mut peers = AutocryptPeers::new();
        for line in text.lines().take(MAX_AUTOCRYPT_PEERS + 1) {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("peer") {
                continue;
            }
            let (Some(addr), Some(fpr)) = (parts.next(), parts.next()) else {
                continue;
            };
            if !addr.contains('@') || fpr.len() < 16 || !fpr.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let mut peer = AutocryptPeer {
                addr: addr.to_ascii_lowercase(),
                fingerprint: fpr.to_ascii_uppercase(),
                prefer_encrypt: false,
                last_seen_unix: 0,
                via_gossip: false,
            };
            for part in parts {
                if let Some(v) = part.strip_prefix("prefer=") {
                    peer.prefer_encrypt = v == "mutual";
                } else if let Some(v) = part.strip_prefix("seen=") {
                    peer.last_seen_unix = v.parse().unwrap_or(0);
                } else if let Some(v) = part.strip_prefix("gossip=") {
                    peer.via_gossip = v == "1";
                }
            }
            peers.upsert(peer);
        }
        peers
    }
}

// ------------------------------------------------------------ harvesting

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarvestAction {
    /// New peer key imported (unverified).
    Imported,
    /// Key already known; peer state refreshed.
    Refreshed,
    /// Header present but refused; reason in the outcome.
    Rejected,
    /// No Autocrypt header on the message.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarvestOutcome {
    pub addr: String,
    pub action: HarvestAction,
    pub fingerprint: Option<String>,
    pub prefer_encrypt: bool,
    pub via_gossip: bool,
    pub detail: String,
}

fn rejected(addr: &str, via_gossip: bool, detail: impl Into<String>) -> HarvestOutcome {
    HarvestOutcome {
        addr: addr.to_string(),
        action: HarvestAction::Rejected,
        fingerprint: None,
        prefer_encrypt: false,
        via_gossip,
        detail: detail.into(),
    }
}

/// Validate one Autocrypt header value against the address it
/// claims to be for, and import its key unverified. Shared by
/// the direct (From) and gossip (recipient) paths; the caller
/// decides which address is authoritative.
fn harvest_header(
    value: &str,
    authoritative_addr: &str,
    message_date_unix: i64,
    via_gossip: bool,
    keyring: &mut Keyring,
    peers: &mut AutocryptPeers,
    now_unix: u32,
) -> HarvestOutcome {
    let want = authoritative_addr.trim().to_ascii_lowercase();
    let header = match parse_autocrypt_header(value) {
        Ok(h) => h,
        Err(e) => return rejected(&want, via_gossip, format!("unusable Autocrypt header: {e}")),
    };
    // Autocrypt Level 1: addr MUST match the From header (for
    // gossip, a recipient). A mismatch is how a sender would
    // plant a key for someone else.
    if header.addr != want {
        return rejected(
            &want,
            via_gossip,
            format!(
                "Autocrypt addr {} does not match {}; key not imported",
                header.addr, want
            ),
        );
    }
    let keys = match parse_keys(&header.keydata) {
        Ok(k) => k,
        Err(e) => return rejected(&want, via_gossip, format!("Autocrypt keydata: {e}")),
    };
    if keys.len() != 1 {
        return rejected(
            &want,
            via_gossip,
            format!("Autocrypt keydata carries {} keys, expected 1", keys.len()),
        );
    }
    let key = &keys[0];
    if key.has_secret() {
        return rejected(
            &want,
            via_gossip,
            "Autocrypt keydata contains secret material; refused",
        );
    }
    if !key.emails().iter().any(|e| e == &want) {
        return rejected(
            &want,
            via_gossip,
            "Autocrypt key has no user ID for this address; not imported",
        );
    }
    let status = key.status(now_unix);
    if status.revoked {
        return rejected(&want, via_gossip, "Autocrypt key is revoked; not imported");
    }
    if !status.self_sig_valid {
        return rejected(
            &want,
            via_gossip,
            "Autocrypt key self-signature does not verify; not imported",
        );
    }
    let fingerprint = key.fingerprint_hex();
    // Never let a harvested header touch an own key: a peer
    // echoing our public key back must not downgrade trust or
    // merge attacker-chosen subkeys into it.
    if let Some(existing) = keyring.by_fingerprint(&fingerprint) {
        if existing.has_secret() || existing.trust == KeyTrust::Own {
            return rejected(
                &want,
                via_gossip,
                "Autocrypt key is an own key; header ignored",
            );
        }
    }
    let known_before = keyring.by_fingerprint(&fingerprint).is_some();
    if let Err(e) = keyring.import(&header.keydata) {
        return rejected(&want, via_gossip, format!("key import failed: {e}"));
    }
    // Import preserves trust; a fresh harvest stays unverified
    // by construction (KeyTrust::Unknown default).
    peers.upsert(AutocryptPeer {
        addr: want.clone(),
        fingerprint: fingerprint.clone(),
        prefer_encrypt: header.prefer_encrypt,
        last_seen_unix: message_date_unix,
        via_gossip,
    });
    HarvestOutcome {
        addr: want,
        action: if known_before {
            HarvestAction::Refreshed
        } else {
            HarvestAction::Imported
        },
        fingerprint: Some(fingerprint),
        prefer_encrypt: header.prefer_encrypt,
        via_gossip,
        detail: if header.prefer_encrypt {
            "peer key harvested (unverified, prefer-encrypt=mutual)".into()
        } else {
            "peer key harvested (unverified)".into()
        },
    }
}

/// Harvest peer keys from a stored message's Autocrypt
/// headers on receipt. Direct header is authoritative for
/// the From address; each gossip header must name a To/Cc
/// recipient of this message. Returns one outcome per header
/// present (empty when the message carries none).
pub fn harvest_message(
    msg: &Message,
    keyring: &mut Keyring,
    peers: &mut AutocryptPeers,
    now_unix: u32,
) -> Vec<HarvestOutcome> {
    let mut out = Vec::new();
    if let Some(value) = &msg.autocrypt {
        out.push(harvest_header(
            value,
            &msg.from.email,
            msg.date_unix,
            false,
            keyring,
            peers,
            now_unix,
        ));
    }
    let recipients: Vec<String> = msg
        .to
        .iter()
        .chain(&msg.cc)
        .map(|a| a.email.to_ascii_lowercase())
        .collect();
    for value in &msg.autocrypt_gossip {
        // Gossip is only meaningful for a recipient; find the
        // claimed addr first so the outcome can name it.
        let claimed = parse_autocrypt_header(value)
            .map(|h| h.addr)
            .unwrap_or_default();
        if claimed.is_empty() || !recipients.contains(&claimed) {
            out.push(rejected(
                &claimed,
                true,
                "Autocrypt-Gossip addr is not a recipient of this message; ignored",
            ));
            continue;
        }
        out.push(harvest_header(
            value,
            &claimed,
            msg.date_unix,
            true,
            keyring,
            peers,
            now_unix,
        ));
    }
    out
}

/// Harvest every stored message that carries Autocrypt
/// headers (receipt sweep after a sync cycle, and on load
/// for mail imported before harvesting existed). Idempotent:
/// re-harvesting refreshes peer state, never duplicates keys.
pub fn harvest_store(
    messages: &[Message],
    keyring: &mut Keyring,
    peers: &mut AutocryptPeers,
    now_unix: u32,
) -> Vec<HarvestOutcome> {
    let mut out = Vec::new();
    for msg in messages {
        if msg.autocrypt.is_some() || !msg.autocrypt_gossip.is_empty() {
            out.extend(harvest_message(msg, keyring, peers, now_unix));
        }
    }
    out
}

// ------------------------------------------------------------ recommendation

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionRecommendation {
    /// All recipients have usable keys and mutual preference.
    Encrypt,
    /// Keys exist but preference is not mutual everywhere.
    Discourage,
    /// At least one recipient has no usable key.
    Disable,
}

impl EncryptionRecommendation {
    pub fn label(self) -> &'static str {
        match self {
            EncryptionRecommendation::Encrypt => "encryption recommended (mutual Autocrypt)",
            EncryptionRecommendation::Discourage => {
                "encryption possible, but not mutually preferred"
            }
            EncryptionRecommendation::Disable => "encryption unavailable for a recipient",
        }
    }
}

/// Autocrypt Level 1 recommendation for a recipient set.
/// `own_prefer_encrypt` is our own header preference. This
/// only *recommends*; compose never auto-encrypts silently.
pub fn encryption_recommendation(
    recipients: &[String],
    own_prefer_encrypt: bool,
    keyring: &Keyring,
    peers: &AutocryptPeers,
    now_unix: u32,
) -> EncryptionRecommendation {
    if recipients.is_empty() {
        return EncryptionRecommendation::Disable;
    }
    let mut all_mutual = own_prefer_encrypt;
    for addr in recipients {
        if keyring.encryption_key_for(addr, now_unix).is_none() {
            return EncryptionRecommendation::Disable;
        }
        match peers.peer(addr) {
            Some(peer) if peer.prefer_encrypt => {}
            // A verified key with no Autocrypt state still
            // counts as encryptable but not mutual.
            _ => all_mutual = false,
        }
    }
    if all_mutual {
        EncryptionRecommendation::Encrypt
    } else {
        EncryptionRecommendation::Discourage
    }
}

// ------------------------------------------------------------ compose PGP/MIME

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposePgpMode {
    /// RFC 3156 multipart (signed / encrypted). Default.
    Mime,
    /// Inline armor / clearsign in a text/plain body.
    Inline,
}

impl ComposePgpMode {
    pub fn label(self) -> &'static str {
        match self {
            ComposePgpMode::Mime => "PGP/MIME",
            ComposePgpMode::Inline => "Inline PGP",
        }
    }
    pub fn toggled(self) -> ComposePgpMode {
        match self {
            ComposePgpMode::Mime => ComposePgpMode::Inline,
            ComposePgpMode::Inline => ComposePgpMode::Mime,
        }
    }
}

/// The inner MIME part that PGP/MIME signs/encrypts: a
/// text/plain part, or multipart/mixed carrying the text
/// plus every attachment (base64) when attachments exist —
/// so encrypting a draft encrypts its attachments too,
/// instead of leaving them outside the envelope.
pub fn build_inner_mime_part(body: &str, attachments: &[Attachment]) -> PgpResult<String> {
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n{}",
        body.replace("\r\n", "\n").replace('\n', "\r\n")
    );
    if attachments.is_empty() {
        return Ok(text_part);
    }
    for att in attachments {
        if att.data.is_empty() && att.size_bytes > 0 {
            return Err(PgpError::Malformed(format!(
                "attachment {:?} has no stored bytes and cannot be protected",
                att.filename
            )));
        }
        if att.filename.chars().any(|c| c.is_control() || c == '"') {
            return Err(PgpError::Malformed(format!(
                "attachment filename {:?} is not safe for a MIME part",
                att.filename
            )));
        }
    }
    // Boundary from content length + attachment count; the
    // body is checked for collision rather than trusted.
    let boundary = format!(
        "crabby-inner-{}-{}",
        body.len(),
        attachments.iter().map(|a| a.data.len()).sum::<usize>()
    );
    if body.contains(&boundary) {
        return Err(PgpError::Malformed(
            "message body collides with the inner MIME boundary".into(),
        ));
    }
    let mut out = format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n{text_part}"
    );
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    for att in attachments {
        let ctype = if att.content_type.is_empty()
            || att.content_type.chars().any(|c| c.is_control() || c == ' ')
        {
            "application/octet-stream"
        } else {
            att.content_type.as_str()
        };
        out.push_str(&format!(
            "--{boundary}\r\nContent-Type: {ctype}; name=\"{}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"{}\"\r\n\r\n",
            att.filename, att.filename
        ));
        let encoded = base64_encode(&att.data);
        for chunk in encoded.as_bytes().chunks(76) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out)
}

/// Build the PGP/MIME (content-type, body) for a compose
/// draft. Encrypt wins over sign-only; sign+encrypt is
/// sign-then-encrypt inside the envelope. Refuses (never
/// falls back to cleartext) when a needed key is missing —
/// the caller passes already-resolved keys.
pub fn build_compose_pgp_mime(
    body: &str,
    attachments: &[Attachment],
    sign_with: Option<&PgpKey>,
    encrypt_to: Option<&[&PgpKey]>,
    created: u32,
) -> PgpResult<(String, String)> {
    let inner = build_inner_mime_part(body, attachments)?;
    match encrypt_to {
        Some(recipients) => {
            if recipients.is_empty() {
                return Err(PgpError::NoKey(
                    "PGP/MIME encryption needs at least one recipient key".into(),
                ));
            }
            build_encrypted_mime(
                recipients,
                &inner,
                sign_with,
                &EncryptOptions {
                    created,
                    ..Default::default()
                },
            )
        }
        None => {
            let key = sign_with.ok_or_else(|| {
                PgpError::NoKey("PGP/MIME signing needs an own unlocked key".into())
            })?;
            build_signed_mime(key, &inner, created)
        }
    }
}

/// Resolve recipient encryption keys for compose, naming the
/// first recipient without a usable key. Bcc recipients are
/// included by the caller (they must be able to decrypt).
pub fn resolve_recipient_keys<'a>(
    keyring: &'a Keyring,
    recipients: &[String],
    now_unix: u32,
) -> Result<Vec<&'a PgpKey>, String> {
    let mut out: Vec<&PgpKey> = Vec::new();
    for addr in recipients {
        let email = addr
            .rsplit('<')
            .next()
            .unwrap_or(addr)
            .trim()
            .trim_end_matches('>')
            .trim()
            .to_ascii_lowercase();
        if email.is_empty() {
            continue;
        }
        match keyring.encryption_key_for(&email, now_unix) {
            Some(key) => {
                if !out
                    .iter()
                    .any(|k| k.fingerprint_hex() == key.fingerprint_hex())
                {
                    out.push(key);
                }
            }
            None => {
                return Err(format!(
                    "no usable OpenPGP key in the keyring for {email}; \
                     import or harvest their public key first (mail was not queued)"
                ))
            }
        }
    }
    if out.is_empty() {
        return Err("OpenPGP encryption needs at least one recipient".into());
    }
    Ok(out)
}

/// Leap-18: warnings owed before encrypting to recipients
/// whose keys are not fully verified. Encryption still
/// proceeds when the user explicitly toggled it (Autocrypt
/// opportunistic encryption is a real mode), but never
/// silently: compose surfaces these lines so "encrypted"
/// is not mistaken for "encrypted to a verified key".
pub fn recipient_trust_warnings(
    keyring: &Keyring,
    entries: &[String],
    records: &TrustRecords,
    now_unix: u32,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for entry in entries {
        for addr in entry.split(',') {
            let addr = addr.trim().trim_matches(|c| c == '<' || c == '>');
            let Some(email) = addr
                .rsplit('<')
                .next()
                .map(|e| e.trim().trim_end_matches('>').to_ascii_lowercase())
                .filter(|e| e.contains('@'))
            else {
                continue;
            };
            if warnings.iter().any(|w: &String| w.contains(&email)) {
                continue;
            }
            match keyring
                .by_email(&email)
                .into_iter()
                .find(|k| k.status(now_unix).can_encrypt)
            {
                None => warnings.push(format!(
                    "No usable OpenPGP key for {email}; encryption will refuse to queue."
                )),
                Some(key) => {
                    let eff = effective_trust(key, records, now_unix);
                    if !eff.fully_verified && !key.has_secret() {
                        warnings.push(format!(
                            "Key for {email} is {}: {}. Encrypting to it does not prove the recipient's identity.",
                            eff.label, eff.detail
                        ));
                    }
                }
            }
        }
    }
    warnings
}

// ------------------------------------------------------------ key manager model

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub fingerprint: String,
    pub fingerprint_grouped: String,
    pub key_id: String,
    pub user_id: String,
    pub emails: Vec<String>,
    pub trust: KeyTrust,
    pub trust_label: &'static str,
    pub status_label: String,
    pub can_sign: bool,
    pub can_encrypt: bool,
    pub has_secret: bool,
    pub expires_unix: Option<u32>,
    pub created_unix: u32,
    /// Leap-18 health flags the verify ceremony gates on.
    pub revoked: bool,
    pub expired: bool,
    pub self_sig_valid: bool,
    /// Leap-18 effective-trust detail line (provenance or
    /// staleness warning); empty when nothing extra is owed.
    pub trust_detail: String,
}

/// View-model rows for the key-management dialog, own keys
/// first, then by user ID.
pub fn key_rows(keyring: &Keyring, now_unix: u32) -> Vec<KeyRow> {
    key_rows_with_trust(keyring, now_unix, &TrustRecords::default())
}

/// Leap-18: [`key_rows`] with verification provenance folded
/// into each row's trust label/detail.
pub fn key_rows_with_trust(
    keyring: &Keyring,
    now_unix: u32,
    records: &TrustRecords,
) -> Vec<KeyRow> {
    let mut rows: Vec<KeyRow> = keyring
        .keys
        .iter()
        .map(|key| {
            let status = key.status(now_unix);
            let mut flags = Vec::new();
            if status.revoked {
                flags.push("revoked");
            }
            if status.expired {
                flags.push("expired");
            }
            if !status.self_sig_valid {
                flags.push("self-signature not verified");
            }
            if status.can_sign {
                flags.push("sign");
            }
            if status.can_encrypt {
                flags.push("encrypt");
            }
            if key.has_secret() {
                flags.push("secret held");
            }
            KeyRow {
                fingerprint: key.fingerprint_hex(),
                fingerprint_grouped: fingerprint_grouped(&key.primary.fingerprint),
                key_id: key.key_id_hex(),
                user_id: key
                    .primary_user_id()
                    .map(|u| u.text.clone())
                    .unwrap_or_else(|| "(no user ID)".into()),
                emails: key.emails(),
                trust: key.trust,
                trust_label: effective_trust(key, records, now_unix).label,
                status_label: flags.join(", "),
                can_sign: status.can_sign,
                can_encrypt: status.can_encrypt,
                has_secret: key.has_secret(),
                expires_unix: status.expires_unix,
                created_unix: key.primary.created,
                revoked: status.revoked,
                expired: status.expired,
                self_sig_valid: status.self_sig_valid,
                trust_detail: effective_trust(key, records, now_unix).detail,
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.has_secret
            .cmp(&a.has_secret)
            .then_with(|| a.user_id.cmp(&b.user_id))
    });
    rows
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAction {
    /// Mark verified (user checked fingerprint out of band).
    Verify,
    /// Drop back to unverified.
    Unverify,
    /// First remove click: arm confirmation.
    ArmRemove,
    /// Confirmed removal.
    Remove,
    /// Export the public key (armored) for sharing.
    ExportPublic,
}

/// Pure state behind the key-management dialog. The GUI
/// renders rows and forwards clicks/keys; every mutation
/// goes through [`KeyManager::apply`] so the rules (own keys
/// cannot be unverified, removal needs confirmation, export
/// never includes secret material) are tested without pixels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyManager {
    pub selected: usize,
    pub confirm_remove: bool,
    pub notice: String,
    /// Armored public key produced by the last export action.
    pub exported_public_key: Option<String>,
    /// Leap-17 dialog paging over the key list.
    pub pager: KeyPager,
    /// Leap-17 generate/import/lookup form state.
    pub form: KeyFormState,
    /// Leap-17 own Autocrypt prefer-encrypt=mutual opt-in.
    /// Off by default; only the dialog toggle flips it.
    pub own_prefer_encrypt: bool,
    /// Leap-18 verification provenance, persisted by the
    /// host next to the keyring (`pgp-trust-records.txt`).
    pub trust_records: TrustRecords,
    /// Leap-18 open verification ceremony, if any. While
    /// open, the dialog panel is the ceremony, not the
    /// selected-key detail.
    pub verify: Option<VerifyCeremony>,
}

impl KeyManager {
    pub fn new() -> KeyManager {
        KeyManager::default()
    }
    pub fn select(&mut self, index: usize, row_count: usize) {
        if row_count > 0 {
            let next = index.min(row_count - 1);
            if next != self.selected {
                // A ceremony is bound to one key; moving the
                // selection abandons it rather than letting a
                // typed fingerprint verify the wrong key.
                self.verify = None;
            }
            self.selected = next;
            self.confirm_remove = false;
            self.pager.ensure_visible(self.selected, row_count);
        }
    }
    pub fn move_selection(&mut self, delta: i32, row_count: usize) {
        if row_count == 0 {
            return;
        }
        let next = (self.selected as i32 + delta).clamp(0, row_count as i32 - 1);
        self.select(next as usize, row_count);
    }

    /// Apply an action to the selected key. Returns true when
    /// the keyring changed and must be persisted.
    pub fn apply(&mut self, action: KeyAction, keyring: &mut Keyring, now_unix: u32) -> bool {
        let rows = key_rows_with_trust(keyring, now_unix, &self.trust_records);
        let Some(row) = rows.get(self.selected.min(rows.len().saturating_sub(1))) else {
            self.notice = "Keyring is empty. Generate or import a key first.".into();
            return false;
        };
        let fingerprint = row.fingerprint.clone();
        match action {
            KeyAction::Verify => {
                // Leap-18: Verify opens the ceremony; it never
                // marks trust by itself. Confirmation happens
                // in `confirm_verify` after an exact typed
                // fingerprint match + method + acknowledgement.
                match VerifyCeremony::open(row) {
                    Ok(ceremony) => {
                        self.notice = format!(
                            "Verify {}: type or paste the fingerprint you checked out of band, choose how you checked it, then confirm. Nothing is trusted yet.",
                            row.user_id
                        );
                        self.verify = Some(ceremony);
                    }
                    Err(reason) => {
                        self.verify = None;
                        self.notice = reason;
                    }
                }
                false
            }
            KeyAction::Unverify => {
                if row.has_secret {
                    self.notice = "Own key cannot be marked unverified.".into();
                    return false;
                }
                if let Some(key) = keyring.by_fingerprint_mut(&fingerprint) {
                    key.trust = KeyTrust::Unknown;
                }
                self.trust_records.remove(&fingerprint);
                self.verify = None;
                self.notice = "Marked unverified; verification record removed.".into();
                true
            }
            KeyAction::ArmRemove => {
                self.confirm_remove = true;
                self.notice = if row.has_secret {
                    "This is an OWN key: removing it destroys the only local secret copy. \
                     Click Remove again to confirm."
                        .into()
                } else {
                    "Click Remove again to confirm removing this key.".into()
                };
                false
            }
            KeyAction::Remove => {
                if !self.confirm_remove {
                    return self.apply(KeyAction::ArmRemove, keyring, now_unix);
                }
                self.confirm_remove = false;
                self.verify = None;
                let removed = keyring.remove(&fingerprint);
                if removed {
                    self.trust_records.remove(&fingerprint);
                }
                if self.selected > 0 {
                    self.selected -= 1;
                }
                self.notice = if removed {
                    format!("Removed key {}.", row.key_id)
                } else {
                    "Key was already gone.".into()
                };
                removed
            }
            KeyAction::ExportPublic => {
                match keyring.by_fingerprint(&fingerprint) {
                    Some(key) => {
                        self.exported_public_key = Some(export_public_key(key));
                        self.notice =
                            "Public key exported (armor shown in dialog; secret material is never exported here)."
                                .into();
                    }
                    None => self.notice = "Key not found.".into(),
                }
                false
            }
        }
    }

    /// Leap-18: complete the open verification ceremony.
    /// Returns true when the keyring (and trust records)
    /// changed and must be persisted. Every failure leaves
    /// trust untouched and says exactly what is missing.
    pub fn confirm_verify(&mut self, keyring: &mut Keyring, now_unix: u32) -> bool {
        let Some(ceremony) = self.verify.clone() else {
            self.notice =
                "No verification is in progress. Select a peer key and click Verify first.".into();
            return false;
        };
        let rows = key_rows_with_trust(keyring, now_unix, &self.trust_records);
        let Some(row) = rows.iter().find(|r| r.fingerprint == ceremony.fingerprint) else {
            self.verify = None;
            self.notice = "That key is no longer in the keyring; verification cancelled.".into();
            return false;
        };
        if let Err(reason) = ceremony.check(row) {
            self.notice = reason;
            return false;
        }
        if let Some(key) = keyring.by_fingerprint_mut(&ceremony.fingerprint) {
            key.trust = KeyTrust::Verified;
        }
        self.trust_records.upsert(TrustRecord {
            fingerprint: ceremony.fingerprint.clone(),
            verified_unix: now_unix as i64,
            method: ceremony.method,
            user_id: row.user_id.clone(),
            emails: row.emails.clone(),
        });
        self.verify = None;
        self.notice = format!(
            "Verified {} ({}) by {} fingerprint check. Recorded; unverify removes the record.",
            row.user_id,
            row.fingerprint_grouped,
            ceremony.method.label()
        );
        true
    }

    /// Leap-18: abandon the open ceremony; trust unchanged.
    pub fn cancel_verify(&mut self) {
        if self.verify.take().is_some() {
            self.notice = "Verification cancelled; trust unchanged.".into();
        }
    }
}

// ------------------------------------------------------------ trust / verification (Leap-18)

/// How the user checked a fingerprint out of band. Recorded
/// with the verification so a later reader knows what
/// "verified" actually rested on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerificationMethod {
    #[default]
    InPerson,
    VoiceCall,
    VideoCall,
    OfficialWebsite,
    BusinessCard,
    OtherOutOfBand,
}

impl VerificationMethod {
    pub fn label(self) -> &'static str {
        match self {
            VerificationMethod::InPerson => "in person",
            VerificationMethod::VoiceCall => "voice call",
            VerificationMethod::VideoCall => "video call",
            VerificationMethod::OfficialWebsite => "official website",
            VerificationMethod::BusinessCard => "business card",
            VerificationMethod::OtherOutOfBand => "other out-of-band channel",
        }
    }
    pub fn store_label(self) -> &'static str {
        match self {
            VerificationMethod::InPerson => "in-person",
            VerificationMethod::VoiceCall => "voice-call",
            VerificationMethod::VideoCall => "video-call",
            VerificationMethod::OfficialWebsite => "official-website",
            VerificationMethod::BusinessCard => "business-card",
            VerificationMethod::OtherOutOfBand => "other",
        }
    }
    pub fn from_label(s: &str) -> Option<VerificationMethod> {
        Some(match s {
            "in-person" => VerificationMethod::InPerson,
            "voice-call" => VerificationMethod::VoiceCall,
            "video-call" => VerificationMethod::VideoCall,
            "official-website" => VerificationMethod::OfficialWebsite,
            "business-card" => VerificationMethod::BusinessCard,
            "other" => VerificationMethod::OtherOutOfBand,
            _ => return None,
        })
    }
    pub fn cycle(self) -> VerificationMethod {
        match self {
            VerificationMethod::InPerson => VerificationMethod::VoiceCall,
            VerificationMethod::VoiceCall => VerificationMethod::VideoCall,
            VerificationMethod::VideoCall => VerificationMethod::OfficialWebsite,
            VerificationMethod::OfficialWebsite => VerificationMethod::BusinessCard,
            VerificationMethod::BusinessCard => VerificationMethod::OtherOutOfBand,
            VerificationMethod::OtherOutOfBand => VerificationMethod::InPerson,
        }
    }
}

/// Provenance of one verification: when, how, and what the
/// key claimed at the time (so later user-ID changes are
/// visible as staleness, not silently absorbed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRecord {
    pub fingerprint: String,
    pub verified_unix: i64,
    pub method: VerificationMethod,
    pub user_id: String,
    pub emails: Vec<String>,
}

/// Most verification records kept.
pub const MAX_TRUST_RECORDS: usize = 4_096;

fn escape_record_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn unescape_record_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// All verification records, persisted as text next to the
/// keyring. A record alone never grants trust: the keyring's
/// `KeyTrust::Verified` must also be set, and
/// [`effective_trust`] cross-checks both against key health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustRecords {
    pub records: Vec<TrustRecord>,
}

impl TrustRecords {
    pub fn get(&self, fingerprint: &str) -> Option<&TrustRecord> {
        let want = fingerprint.trim().to_ascii_uppercase();
        self.records.iter().find(|r| r.fingerprint == want)
    }
    pub fn upsert(&mut self, record: TrustRecord) {
        if let Some(existing) = self
            .records
            .iter_mut()
            .find(|r| r.fingerprint == record.fingerprint)
        {
            *existing = record;
        } else if self.records.len() < MAX_TRUST_RECORDS {
            self.records.push(record);
        }
    }
    pub fn remove(&mut self, fingerprint: &str) -> bool {
        let want = fingerprint.trim().to_ascii_uppercase();
        let before = self.records.len();
        self.records.retain(|r| r.fingerprint != want);
        self.records.len() != before
    }
    /// Drop records whose key left the keyring, so a stale
    /// file cannot resurrect provenance for a re-imported
    /// key the user never re-verified in this keyring.
    pub fn prune_to_keyring(&mut self, keyring: &Keyring) -> usize {
        let before = self.records.len();
        self.records
            .retain(|r| keyring.by_fingerprint(&r.fingerprint).is_some());
        before - self.records.len()
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-mail pgp trust records v1\n");
        for r in &self.records {
            out.push_str(&format!(
                "record\t{}\t{}\t{}\t{}\t{}\n",
                r.fingerprint,
                r.verified_unix,
                r.method.store_label(),
                escape_record_field(&r.user_id),
                escape_record_field(&r.emails.join(",")),
            ));
        }
        out
    }
    pub fn deserialize(text: &str) -> TrustRecords {
        let mut records = TrustRecords::default();
        for line in text.lines().take(MAX_TRUST_RECORDS + 1) {
            let mut parts = line.split('\t');
            if parts.next() != Some("record") {
                continue;
            }
            let (Some(fpr), Some(unix), Some(method), Some(uid), Some(emails)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            let Some(fingerprint) = normalize_fingerprint_input(fpr) else {
                continue;
            };
            let (Ok(verified_unix), Some(method)) =
                (unix.parse::<i64>(), VerificationMethod::from_label(method))
            else {
                continue;
            };
            if verified_unix < 0 {
                continue;
            }
            let emails = unescape_record_field(emails)
                .split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| e.contains('@'))
                .take(16)
                .collect();
            records.upsert(TrustRecord {
                fingerprint,
                verified_unix,
                method,
                user_id: unescape_record_field(uid),
                emails,
            });
        }
        records
    }
}

/// Normalize a typed/pasted fingerprint: spaces, dashes,
/// colons and a `0x` prefix are presentation, not identity.
/// Returns the uppercase hex only for a full-length
/// fingerprint (40 hex = v4, 64 hex = v6); a key ID or a
/// partial fingerprint is never enough to verify.
pub fn normalize_fingerprint_input(input: &str) -> Option<String> {
    let mut cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | ':' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.len() > 2 && cleaned[..2].eq_ignore_ascii_case("0x") {
        cleaned = cleaned[2..].to_string();
    }
    let cleaned = cleaned.to_ascii_uppercase();
    if matches!(cleaned.len(), 40 | 64) && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// Grouped (4-hex) chunks of a fingerprint, for the
/// chunk-by-chunk comparison display.
pub fn fingerprint_chunks(fingerprint: &str) -> Vec<String> {
    fingerprint
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect()
}

/// The verification ceremony state: bound to one key, holds
/// the typed fingerprint, the chosen method, and the
/// explicit acknowledgement. Confirmation is possible only
/// when all three line up (`check`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyCeremony {
    pub fingerprint: String,
    pub user_id: String,
    pub typed: String,
    pub method: VerificationMethod,
    pub acknowledged: bool,
}

impl VerifyCeremony {
    /// Open a ceremony for a row, refusing keys that must
    /// not be verified at all.
    pub fn open(row: &KeyRow) -> Result<VerifyCeremony, String> {
        if row.has_secret {
            return Err(
                "Own key: trust is implied by holding the secret; no verification needed.".into(),
            );
        }
        if row.revoked || row.trust == KeyTrust::Revoked {
            return Err(format!(
                "{} is revoked and cannot be verified. Remove it or import its replacement, then verify that key.",
                row.user_id
            ));
        }
        if row.expired {
            return Err(format!(
                "{} is expired and cannot be verified. Ask the owner for a current key, then verify that key.",
                row.user_id
            ));
        }
        if !row.self_sig_valid {
            return Err(format!(
                "{} has no valid self-signature, so its user IDs are not bound to the key. It cannot be verified; re-import a clean copy first.",
                row.user_id
            ));
        }
        if row.emails.is_empty() {
            return Err(format!(
                "{} carries no email user ID, so there is no address to bind trust to. It cannot be verified for mail.",
                row.user_id
            ));
        }
        Ok(VerifyCeremony {
            fingerprint: row.fingerprint.clone(),
            user_id: row.user_id.clone(),
            typed: String::new(),
            method: VerificationMethod::InPerson,
            acknowledged: false,
        })
    }

    pub fn push_text(&mut self, text: &str) {
        for c in text.chars() {
            if self.typed.len() < 128 && !c.is_control() {
                self.typed.push(c);
            }
        }
    }
    pub fn backspace(&mut self) {
        self.typed.pop();
    }
    pub fn cycle_method(&mut self) {
        self.method = self.method.cycle();
    }
    pub fn toggle_acknowledged(&mut self) {
        self.acknowledged = !self.acknowledged;
    }

    /// Per-chunk match state for display: `Some(true)` exact
    /// chunk, `Some(false)` typed but different, `None` not
    /// typed yet. Lets the user see *where* a pasted
    /// fingerprint diverges instead of a bare mismatch.
    pub fn chunk_states(&self) -> Vec<Option<bool>> {
        let want = fingerprint_chunks(&self.fingerprint);
        let typed_clean: String = self
            .typed
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | ':' | '\t'))
            .collect::<String>()
            .to_ascii_uppercase();
        let typed_clean = typed_clean
            .strip_prefix("0X")
            .unwrap_or(&typed_clean)
            .to_string();
        want.iter()
            .enumerate()
            .map(|(i, chunk)| {
                let start = i * 4;
                if typed_clean.len() <= start {
                    None
                } else if typed_clean.len() < start + 4 {
                    // Partial chunk: matches so far or not.
                    // Pasted text may be multibyte; never slice
                    // at a non-boundary offset.
                    Some(
                        typed_clean
                            .get(start..)
                            .is_some_and(|rest| chunk.starts_with(rest)),
                    )
                } else {
                    Some(typed_clean.get(start..start + 4) == Some(chunk.as_str()))
                }
            })
            .collect()
    }

    /// Live one-line guidance for the dialog.
    pub fn guidance(&self) -> String {
        if self.typed.trim().is_empty() {
            return "Type or paste the full fingerprint from the out-of-band source. A key ID (last 16 hex) is not enough.".into();
        }
        match normalize_fingerprint_input(&self.typed) {
            None => {
                let hex_len = self
                    .typed
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .count();
                format!(
                    "Not a full fingerprint yet ({hex_len} hex digits; need {}). Keep typing, or check for a truncated paste.",
                    self.fingerprint.len()
                )
            }
            Some(typed) if typed != self.fingerprint => {
                let first_bad = self
                    .chunk_states()
                    .iter()
                    .position(|s| *s == Some(false))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                format!(
                    "Fingerprint does not match (first difference in group {first_bad}). Do not verify: this may be a different key."
                )
            }
            Some(_) if !self.acknowledged => {
                "Fingerprint matches exactly. Confirm how you checked it, tick the acknowledgement, then Verify.".into()
            }
            Some(_) => "Fingerprint matches and the check is acknowledged. Verify records this provenance.".into(),
        }
    }

    /// The confirmation gate. Re-checks key health at
    /// confirm time (the key may have expired or been
    /// revoked while the dialog sat open).
    pub fn check(&self, row: &KeyRow) -> Result<(), String> {
        if row.fingerprint != self.fingerprint {
            return Err("Verification is bound to a different key; cancelled for safety.".into());
        }
        // Re-run the open gates against current health.
        VerifyCeremony::open(row)?;
        match normalize_fingerprint_input(&self.typed) {
            None => Err(
                "Type the full fingerprint you checked out of band first; a key ID or partial fingerprint cannot verify a key."
                    .into(),
            ),
            Some(typed) if typed != self.fingerprint => Err(format!(
                "Typed fingerprint does not match {}. Nothing was verified.",
                row.fingerprint_grouped
            )),
            Some(_) if !self.acknowledged => Err(
                "Tick the acknowledgement that you compared this fingerprint out of band, then confirm."
                    .into(),
            ),
            Some(_) => Ok(()),
        }
    }
}

/// Effective trust for display: the stored trust crossed
/// with provenance and current key health.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveTrust {
    pub label: &'static str,
    pub detail: String,
    /// True only for a verified, healthy key with a record
    /// that still matches its user IDs.
    pub fully_verified: bool,
}

pub fn effective_trust(key: &PgpKey, records: &TrustRecords, now_unix: u32) -> EffectiveTrust {
    let status = key.status(now_unix);
    if key.has_secret() {
        return EffectiveTrust {
            label: "own key",
            detail: "Secret held locally; protect it with its passphrase.".into(),
            fully_verified: false,
        };
    }
    if status.revoked || key.trust == KeyTrust::Revoked {
        return EffectiveTrust {
            label: "revoked",
            detail: "Revoked key: do not encrypt to it or trust its signatures.".into(),
            fully_verified: false,
        };
    }
    if key.trust != KeyTrust::Verified {
        return EffectiveTrust {
            label: "unverified",
            detail: if status.expired {
                "Unverified and expired.".into()
            } else {
                "Not verified: check the fingerprint out of band before trusting it.".into()
            },
            fully_verified: false,
        };
    }
    let Some(record) = records.get(&key.fingerprint_hex()) else {
        return EffectiveTrust {
            label: "verified (no record)",
            detail: "Marked verified before provenance recording; re-verify to record how it was checked.".into(),
            fully_verified: false,
        };
    };
    if status.expired {
        return EffectiveTrust {
            label: "verified, expired",
            detail: format!(
                "Verified by {} check, but the key has since expired. Ask for a current key.",
                record.method.label()
            ),
            fully_verified: false,
        };
    }
    if !status.self_sig_valid {
        return EffectiveTrust {
            label: "verified, check key",
            detail: "Verified earlier, but the key no longer has a valid self-signature. Re-import and re-verify.".into(),
            fully_verified: false,
        };
    }
    let current_emails: Vec<String> = key
        .emails()
        .iter()
        .map(|e| e.to_ascii_lowercase())
        .collect();
    let new_emails: Vec<&String> = current_emails
        .iter()
        .filter(|e| !record.emails.contains(e))
        .collect();
    if !new_emails.is_empty() {
        return EffectiveTrust {
            label: "verified, new user ID",
            detail: format!(
                "Verified by {} check for {}, but the key now also claims {}. Re-verify before trusting the new address.",
                record.method.label(),
                record.emails.join(", "),
                new_emails
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            fully_verified: false,
        };
    }
    EffectiveTrust {
        label: "verified",
        detail: format!(
            "Verified by {} fingerprint check (unix {}).",
            record.method.label(),
            record.verified_unix
        ),
        fully_verified: true,
    }
}

// ------------------------------------------------------------ keyserver / WKD

/// z-base-32 alphabet (WKD local-part hash encoding).
const ZBASE32: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

pub fn zbase32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ZBASE32[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ZBASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn split_email(email: &str) -> Option<(String, String)> {
    let email = email.trim().to_ascii_lowercase();
    let (local, domain) = email.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
        || domain
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.')))
    {
        return None;
    }
    Some((local.to_string(), domain.to_string()))
}

/// WKD URL for an address. Advanced method (preferred):
/// `https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>?l=<local>`
/// Direct method: `https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<local>`.
/// The hash is z-base-32(SHA-1(lowercased local part)).
pub fn wkd_url(email: &str, advanced: bool) -> Option<String> {
    let (local, domain) = split_email(email)?;
    let hash = zbase32_encode(&foundation::crypto::sha1(local.as_bytes()));
    let local_q = percent_encode(&local);
    Some(if advanced {
        format!("https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local_q}")
    } else {
        format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local_q}")
    })
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupSource {
    WkdAdvanced,
    WkdDirect,
    /// HKP/VKS-style keyserver (e.g. keys.openpgp.org).
    Keyserver,
}

impl LookupSource {
    pub fn label(self) -> &'static str {
        match self {
            LookupSource::WkdAdvanced => "Web Key Directory (advanced)",
            LookupSource::WkdDirect => "Web Key Directory (direct)",
            LookupSource::Keyserver => "keyserver",
        }
    }
}

/// A planned key lookup. Building the plan performs no
/// network I/O; `transport_gate` states exactly why the
/// fetch step is not automatic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLookupPlan {
    pub query: String,
    pub source: LookupSource,
    pub url: String,
    /// Human gate text shown before any fetch could run.
    pub transport_gate: String,
    /// True only when the user explicitly confirmed this
    /// lookup (privacy: the server learns the address).
    pub user_confirmed: bool,
}

/// Plan a lookup by email (WKD) or fingerprint/email
/// (keyserver). `server` is a bare host for keyserver plans.
/// Returns an error string for unusable queries/hosts —
/// never a silently guessed URL.
pub fn plan_key_lookup(
    query: &str,
    source: LookupSource,
    server: Option<&str>,
    user_confirmed: bool,
) -> Result<KeyLookupPlan, String> {
    let query = query.trim().to_string();
    let url = match source {
        LookupSource::WkdAdvanced => wkd_url(&query, true)
            .ok_or_else(|| format!("{query:?} is not an email address for WKD"))?,
        LookupSource::WkdDirect => wkd_url(&query, false)
            .ok_or_else(|| format!("{query:?} is not an email address for WKD"))?,
        LookupSource::Keyserver => {
            let host = server
                .unwrap_or("keys.openpgp.org")
                .trim()
                .to_ascii_lowercase();
            if host.is_empty()
                || !host.contains('.')
                || host
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.')))
            {
                return Err(format!("{host:?} is not a valid keyserver host"));
            }
            let is_fpr =
                query.len() >= 16 && query.chars().all(|c| c.is_ascii_hexdigit() || c == ' ');
            if is_fpr {
                let fpr: String = query.chars().filter(|c| *c != ' ').collect();
                format!(
                    "https://{host}/pks/lookup?op=get&options=mr&search=0x{}",
                    fpr.to_ascii_uppercase()
                )
            } else if split_email(&query).is_some() {
                format!(
                    "https://{host}/pks/lookup?op=get&options=mr&search={}",
                    percent_encode(&query.to_ascii_lowercase())
                )
            } else {
                return Err(format!(
                    "{query:?} is neither a fingerprint nor an email address"
                ));
            }
        }
    };
    Ok(KeyLookupPlan {
        query,
        source,
        url,
        transport_gate: if user_confirmed {
            "Lookup confirmed by user; the HTTPS fetch may run now and the returned key \
             is validated against the query before import (unverified)."
                .into()
        } else {
            "Not fetched: a key lookup tells the server whose key you want, so it runs only \
             after explicit user confirmation. No network request has been made."
                .into()
        },
        user_confirmed,
    })
}

/// One entry from an HKP machine-readable index
/// (`op=index&options=mr`): `pub:<keyid>:<algo>:<len>:<created>:<expires>:<flags>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyserverIndexEntry {
    pub key_id: String,
    pub algo: u8,
    pub created_unix: i64,
    pub expires_unix: Option<i64>,
    pub revoked: bool,
    pub disabled: bool,
    pub user_ids: Vec<String>,
}

pub fn parse_keyserver_index(text: &str) -> Vec<KeyserverIndexEntry> {
    let mut out: Vec<KeyserverIndexEntry> = Vec::new();
    for line in text.lines().take(4_096) {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first().copied() {
            Some("pub") if fields.len() >= 7 => {
                let flags = fields[6];
                out.push(KeyserverIndexEntry {
                    key_id: fields[1].to_ascii_uppercase(),
                    algo: fields[2].parse().unwrap_or(0),
                    created_unix: fields[4].parse().unwrap_or(0),
                    expires_unix: fields[5].parse().ok(),
                    revoked: flags.contains('r'),
                    disabled: flags.contains('d'),
                    user_ids: Vec::new(),
                });
            }
            Some("uid") if fields.len() >= 2 => {
                if let Some(last) = out.last_mut() {
                    // HKP percent-encodes uid text.
                    last.user_ids.push(percent_decode(fields[1]));
                }
            }
            _ => {}
        }
        if out.len() >= 256 {
            break;
        }
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            value
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        } else {
            None
        };
        if let Some(n) = decoded {
            out.push(n);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Validate a fetched key against the lookup query and
/// import it unverified. This is the step that makes a
/// keyserver/WKD answer safe to accept: the server can
/// return anything, so a fingerprint query must match the
/// fingerprint exactly and an email query must match a user
/// ID; secret material and revoked/self-sig-invalid keys are
/// refused. Returns the imported fingerprint.
pub fn import_fetched_key(
    plan: &KeyLookupPlan,
    fetched: &[u8],
    keyring: &mut Keyring,
    now_unix: u32,
) -> PgpResult<String> {
    if !plan.user_confirmed {
        return Err(PgpError::Unsupported(
            "key lookup was not user-confirmed; refusing to import fetched material".into(),
        ));
    }
    // Fetched material may be armored or binary.
    let keys = if fetched.windows(10).any(|w| w == b"-----BEGIN") {
        let text = String::from_utf8_lossy(fetched);
        let mut parsed = Vec::new();
        for block in crate::openpgp::parse_armor(&text)? {
            parsed.extend(parse_keys(&block.data)?);
        }
        parsed
    } else {
        parse_keys(fetched)?
    };
    if keys.len() != 1 {
        return Err(PgpError::Malformed(format!(
            "lookup returned {} keys, expected exactly 1",
            keys.len()
        )));
    }
    let key = &keys[0];
    if key.has_secret() {
        return Err(PgpError::Malformed(
            "lookup returned secret material; refused".into(),
        ));
    }
    let query_fpr: String = plan
        .query
        .chars()
        .filter(|c| *c != ' ')
        .collect::<String>()
        .to_ascii_uppercase();
    let is_fpr_query = query_fpr.len() >= 16 && query_fpr.bytes().all(|b| b.is_ascii_hexdigit());
    if is_fpr_query {
        if key.fingerprint_hex() != query_fpr {
            return Err(PgpError::Malformed(format!(
                "fetched key fingerprint {} does not match the queried fingerprint; not imported",
                key.fingerprint_hex()
            )));
        }
    } else {
        let want = plan.query.trim().to_ascii_lowercase();
        if !key.emails().iter().any(|e| e == &want) {
            return Err(PgpError::Malformed(format!(
                "fetched key has no user ID for {want}; not imported"
            )));
        }
    }
    let status = key.status(now_unix);
    if status.revoked || !status.self_sig_valid {
        return Err(PgpError::Malformed(
            "fetched key is revoked or its self-signature does not verify; not imported".into(),
        ));
    }
    if let Some(existing) = keyring.by_fingerprint(&key.fingerprint_hex()) {
        if existing.has_secret() {
            return Err(PgpError::Malformed(
                "fetched key matches an own key; not merged".into(),
            ));
        }
    }
    let fingerprint = key.fingerprint_hex();
    // Import the parsed key's public packets via armor so the
    // merge path is the same as every other import.
    keyring.import(export_public_key(key).as_bytes())?;
    Ok(fingerprint)
}

// ------------------------------------------------------------ Leap-17: preference, watermark, paging, form, fetch

/// Own Autocrypt `prefer-encrypt` preference. `mutual` is an
/// explicit opt-in: it tells peers we prefer encrypted mail
/// and feeds the recommendation table, so it is never turned
/// on silently. Persisted as text next to the peer state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AutocryptPreference {
    pub prefer_encrypt: bool,
}

impl AutocryptPreference {
    pub fn label(self) -> &'static str {
        if self.prefer_encrypt {
            "mutual (prefer encrypted mail)"
        } else {
            "nopref (no encryption preference)"
        }
    }
    /// The `prefer-encrypt=` attribute value for our header.
    pub fn header_value(self) -> &'static str {
        if self.prefer_encrypt {
            "mutual"
        } else {
            "nopref"
        }
    }
    pub fn toggled(self) -> AutocryptPreference {
        AutocryptPreference {
            prefer_encrypt: !self.prefer_encrypt,
        }
    }
    pub fn serialize(self) -> String {
        format!(
            "# crabby-mail autocrypt preference v1\nprefer-encrypt={}\n",
            self.header_value()
        )
    }
    pub fn deserialize(text: &str) -> AutocryptPreference {
        let mut pref = AutocryptPreference::default();
        for line in text.lines().take(16) {
            if let Some(v) = line.trim().strip_prefix("prefer-encrypt=") {
                pref.prefer_encrypt = v.trim() == "mutual";
            }
        }
        pref
    }
}

/// Most harvested-message fingerprints remembered.
pub const MAX_HARVEST_WATERMARK: usize = 8_192;

/// Harvest watermark: which stored messages have already had
/// their Autocrypt headers processed, so a receipt sweep
/// after each sync does not re-import the whole mailbox.
/// Keyed by message id + a fingerprint of the header values,
/// so a message whose headers change (re-import, repair) is
/// harvested again while an unchanged one is skipped.
/// Bounded; oldest entries evict first (re-harvesting an
/// evicted message is harmless and idempotent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarvestWatermark {
    entries: Vec<(String, u64)>,
    /// Newest message date processed (display/diagnostics).
    pub last_message_unix: i64,
    pub harvested_total: u64,
    pub skipped_total: u64,
}

fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub fn harvest_message_fingerprint(msg: &Message) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash = fnv1a(msg.from.email.as_bytes(), hash);
    hash = fnv1a(&msg.date_unix.to_le_bytes(), hash);
    if let Some(v) = &msg.autocrypt {
        hash = fnv1a(v.as_bytes(), hash);
    }
    for v in &msg.autocrypt_gossip {
        hash = fnv1a(v.as_bytes(), hash);
    }
    hash
}

impl HarvestWatermark {
    pub fn new() -> HarvestWatermark {
        HarvestWatermark::default()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn contains(&self, msg: &Message) -> bool {
        let fp = harvest_message_fingerprint(msg);
        self.entries
            .iter()
            .any(|(id, seen)| id == &msg.id && *seen == fp)
    }
    fn record(&mut self, msg: &Message) {
        let fp = harvest_message_fingerprint(msg);
        self.entries.retain(|(id, _)| id != &msg.id);
        self.entries.push((msg.id.clone(), fp));
        while self.entries.len() > MAX_HARVEST_WATERMARK {
            self.entries.remove(0);
        }
        if msg.date_unix > self.last_message_unix {
            self.last_message_unix = msg.date_unix;
        }
    }
    pub fn serialize(&self) -> String {
        let mut out = format!(
            "# crabby-mail harvest watermark v1\nlast={} harvested={} skipped={}\n",
            self.last_message_unix, self.harvested_total, self.skipped_total
        );
        for (id, fp) in &self.entries {
            // Message ids are arbitrary text; hex keeps the
            // line format unambiguous.
            let hex: String = id.bytes().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!("seen {fp:016x} {hex}\n"));
        }
        out
    }
    pub fn deserialize(text: &str) -> HarvestWatermark {
        let mut wm = HarvestWatermark::new();
        for line in text.lines().take(MAX_HARVEST_WATERMARK + 2) {
            let mut parts = line.split_whitespace();
            match parts.next() {
                Some("seen") => {
                    let (Some(fp), Some(hex)) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    let Ok(fp) = u64::from_str_radix(fp, 16) else {
                        continue;
                    };
                    if hex.len() % 2 != 0 || hex.len() > 1024 {
                        continue;
                    }
                    let bytes: Option<Vec<u8>> = (0..hex.len())
                        .step_by(2)
                        .map(|i| {
                            hex.get(i..i + 2)
                                .and_then(|h| u8::from_str_radix(h, 16).ok())
                        })
                        .collect();
                    if let Some(id) = bytes.and_then(|b| String::from_utf8(b).ok()) {
                        if wm.entries.len() < MAX_HARVEST_WATERMARK {
                            wm.entries.push((id, fp));
                        }
                    }
                }
                Some(first) if first.starts_with("last=") => {
                    for part in std::iter::once(first).chain(parts) {
                        if let Some(v) = part.strip_prefix("last=") {
                            wm.last_message_unix = v.parse().unwrap_or(0);
                        } else if let Some(v) = part.strip_prefix("harvested=") {
                            wm.harvested_total = v.parse().unwrap_or(0);
                        } else if let Some(v) = part.strip_prefix("skipped=") {
                            wm.skipped_total = v.parse().unwrap_or(0);
                        }
                    }
                }
                _ => {}
            }
        }
        wm
    }
}

/// Watermarked receipt sweep: harvest only messages whose
/// Autocrypt headers have not been processed before (or have
/// changed since). Returns outcomes for newly processed
/// messages only; skipped messages are counted on the
/// watermark, never re-imported.
pub fn harvest_store_watermarked(
    messages: &[Message],
    keyring: &mut Keyring,
    peers: &mut AutocryptPeers,
    watermark: &mut HarvestWatermark,
    now_unix: u32,
) -> Vec<HarvestOutcome> {
    let mut out = Vec::new();
    for msg in messages {
        if msg.autocrypt.is_none() && msg.autocrypt_gossip.is_empty() {
            continue;
        }
        if watermark.contains(msg) {
            watermark.skipped_total += 1;
            continue;
        }
        out.extend(harvest_message(msg, keyring, peers, now_unix));
        watermark.record(msg);
        watermark.harvested_total += 1;
    }
    out
}

/// Dialog paging over the key list (the dialog shows one
/// page of rows; selection movement keeps the selected row
/// on the visible page).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyPager {
    pub page: usize,
    pub per_page: usize,
}

impl Default for KeyPager {
    fn default() -> KeyPager {
        KeyPager {
            page: 0,
            per_page: 6,
        }
    }
}

impl KeyPager {
    pub fn page_count(&self, total: usize) -> usize {
        if total == 0 {
            return 1;
        }
        total.div_ceil(self.per_page.max(1))
    }
    pub fn clamp(&mut self, total: usize) {
        self.page = self.page.min(self.page_count(total) - 1);
    }
    /// Visible row range `[start, end)` for the current page.
    pub fn range(&self, total: usize) -> (usize, usize) {
        let per = self.per_page.max(1);
        let page = self.page.min(self.page_count(total) - 1);
        let start = (page * per).min(total);
        (start, (start + per).min(total))
    }
    pub fn next_page(&mut self, total: usize) -> bool {
        self.clamp(total);
        if self.page + 1 < self.page_count(total) {
            self.page += 1;
            true
        } else {
            false
        }
    }
    pub fn prev_page(&mut self, total: usize) -> bool {
        self.clamp(total);
        if self.page > 0 {
            self.page -= 1;
            true
        } else {
            false
        }
    }
    pub fn ensure_visible(&mut self, selected: usize, total: usize) {
        if total == 0 {
            self.page = 0;
            return;
        }
        let per = self.per_page.max(1);
        let (start, end) = self.range(total);
        if selected < start || selected >= end {
            self.page = selected / per;
        }
        self.clamp(total);
    }
    pub fn label(&self, total: usize) -> String {
        if total == 0 {
            return "No keys".into();
        }
        let (start, end) = self.range(total);
        format!(
            "Page {} of {} - keys {}-{} of {}",
            self.page.min(self.page_count(total) - 1) + 1,
            self.page_count(total),
            start + 1,
            end,
            total
        )
    }
}

/// Which panel the key dialog shows below the key list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyFormMode {
    #[default]
    List,
    Generate,
    Import,
    Lookup,
}

impl KeyFormMode {
    pub fn label(self) -> &'static str {
        match self {
            KeyFormMode::List => "Keys",
            KeyFormMode::Generate => "Generate own key",
            KeyFormMode::Import => "Import key file",
            KeyFormMode::Lookup => "Look up key (WKD / keyserver)",
        }
    }
}

/// Generate/import/lookup form model for the key dialog.
/// The passphrase lives only here, masked in the UI, cleared
/// on close and after a successful generate; it is never
/// persisted. Lookup carries its own explicit confirmation
/// flag: arming shows the exact URL, and only a second,
/// confirmed action may fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFormState {
    pub mode: KeyFormMode,
    pub field: usize,
    pub name: String,
    pub email: String,
    pub passphrase: String,
    pub import_path: String,
    pub lookup_query: String,
    pub lookup_source: LookupSource,
    /// Set only by the explicit confirm action in the dialog.
    pub lookup_confirmed: bool,
    /// URL shown to the user when the lookup was armed; the
    /// fetch must match it, so editing the query after arming
    /// disarms instead of fetching something unreviewed.
    pub lookup_armed_url: Option<String>,
    pub last_generated_fingerprint: Option<String>,
}

impl Default for KeyFormState {
    fn default() -> KeyFormState {
        KeyFormState {
            mode: KeyFormMode::List,
            field: 0,
            name: String::new(),
            email: String::new(),
            passphrase: String::new(),
            import_path: String::new(),
            lookup_query: String::new(),
            lookup_source: LookupSource::WkdAdvanced,
            lookup_confirmed: false,
            lookup_armed_url: None,
            last_generated_fingerprint: None,
        }
    }
}

impl KeyFormState {
    pub fn open(&mut self, mode: KeyFormMode, prefill_email: Option<&str>) {
        self.mode = mode;
        self.field = 0;
        self.lookup_confirmed = false;
        self.lookup_armed_url = None;
        if let Some(email) = prefill_email {
            match mode {
                KeyFormMode::Generate if self.email.is_empty() => self.email = email.to_string(),
                KeyFormMode::Lookup => self.lookup_query = email.to_string(),
                _ => {}
            }
        }
    }
    pub fn close(&mut self) {
        self.mode = KeyFormMode::List;
        self.field = 0;
        self.passphrase.clear();
        self.lookup_confirmed = false;
        self.lookup_armed_url = None;
    }
    pub fn field_count(&self) -> usize {
        match self.mode {
            KeyFormMode::List => 0,
            KeyFormMode::Generate => 3,
            KeyFormMode::Import => 2,
            KeyFormMode::Lookup => 1,
        }
    }
    pub fn field_label(&self, index: usize) -> &'static str {
        match (self.mode, index) {
            (KeyFormMode::Generate, 0) => "Name",
            (KeyFormMode::Generate, 1) => "Email",
            (KeyFormMode::Generate, _) => "Passphrase (protects the secret key)",
            (KeyFormMode::Import, 0) => "Key file path (.asc)",
            (KeyFormMode::Import, _) => "Passphrase (only for secret-key files)",
            (KeyFormMode::Lookup, _) => "Email or fingerprint to look up",
            _ => "",
        }
    }
    pub fn field_value(&self, index: usize) -> String {
        match (self.mode, index) {
            (KeyFormMode::Generate, 0) => self.name.clone(),
            (KeyFormMode::Generate, 1) => self.email.clone(),
            (KeyFormMode::Generate, _) => "*".repeat(self.passphrase.chars().count()),
            (KeyFormMode::Import, 0) => self.import_path.clone(),
            (KeyFormMode::Import, _) => "*".repeat(self.passphrase.chars().count()),
            (KeyFormMode::Lookup, _) => self.lookup_query.clone(),
            _ => String::new(),
        }
    }
    fn field_mut(&mut self) -> Option<&mut String> {
        match (self.mode, self.field) {
            (KeyFormMode::Generate, 0) => Some(&mut self.name),
            (KeyFormMode::Generate, 1) => Some(&mut self.email),
            (KeyFormMode::Generate, _) => Some(&mut self.passphrase),
            (KeyFormMode::Import, 0) => Some(&mut self.import_path),
            (KeyFormMode::Import, _) => Some(&mut self.passphrase),
            (KeyFormMode::Lookup, _) => Some(&mut self.lookup_query),
            _ => None,
        }
    }
    pub fn push_text(&mut self, text: &str) {
        let filtered: String = text.chars().filter(|c| !c.is_control()).collect();
        if self.mode == KeyFormMode::Lookup && !filtered.is_empty() {
            // Editing after arming disarms the confirmation.
            self.lookup_confirmed = false;
            self.lookup_armed_url = None;
        }
        if let Some(field) = self.field_mut() {
            if field.len() + filtered.len() <= 512 {
                field.push_str(&filtered);
            }
        }
    }
    pub fn backspace(&mut self) {
        if self.mode == KeyFormMode::Lookup {
            self.lookup_confirmed = false;
            self.lookup_armed_url = None;
        }
        if let Some(field) = self.field_mut() {
            field.pop();
        }
    }
    pub fn next_field(&mut self) {
        let count = self.field_count();
        if count > 0 {
            self.field = (self.field + 1) % count;
        }
    }
    pub fn cycle_lookup_source(&mut self) {
        self.lookup_source = match self.lookup_source {
            LookupSource::WkdAdvanced => LookupSource::WkdDirect,
            LookupSource::WkdDirect => LookupSource::Keyserver,
            LookupSource::Keyserver => LookupSource::WkdAdvanced,
        };
        self.lookup_confirmed = false;
        self.lookup_armed_url = None;
    }

    /// Generate an own key from the form. Refuses a weak
    /// passphrase, a bad address, and a second own key for
    /// the same address. The secret is passphrase-protected
    /// before it enters the keyring, so persisting the
    /// keyring right after is safe; the form passphrase is
    /// cleared either way on success.
    pub fn generate_into(
        &mut self,
        keyring: &mut Keyring,
        now_unix: u32,
    ) -> Result<String, String> {
        let name = self.name.trim().to_string();
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>'))
        {
            return Err("Enter your name for the key's user ID.".into());
        }
        let email = self.email.trim().to_ascii_lowercase();
        if split_email(&email).is_none() {
            return Err(format!("{email:?} is not a usable email address."));
        }
        if self.passphrase.chars().count() < 8 {
            return Err(
                "Passphrase must be at least 8 characters; the secret key is never stored unprotected."
                    .into(),
            );
        }
        if keyring.by_email(&email).iter().any(|k| k.has_secret()) {
            return Err(format!(
                "An own key for {email} already exists; remove it first if you mean to replace it."
            ));
        }
        let mut key = generate_key(&name, &email, now_unix, 0).map_err(|e| e.to_string())?;
        protect_key(&mut key, self.passphrase.as_bytes()).map_err(|e| e.to_string())?;
        let fingerprint = key.fingerprint_hex();
        keyring.keys.push(key);
        self.passphrase.clear();
        self.last_generated_fingerprint = Some(fingerprint.clone());
        self.mode = KeyFormMode::List;
        Ok(fingerprint)
    }

    /// Import key material (armored or binary) from the
    /// import form's file bytes. Public keys land unverified;
    /// a secret key is protected with the form passphrase
    /// when one is typed, and an unprotected secret without
    /// a passphrase is refused rather than persisted in the
    /// clear. Returns a human summary.
    pub fn import_bytes_into(
        &mut self,
        data: &[u8],
        keyring: &mut Keyring,
    ) -> Result<String, String> {
        if data.len() > MAX_KEY_FETCH_BYTES {
            return Err(format!(
                "Key file is {} bytes, over the {}-byte import cap.",
                data.len(),
                MAX_KEY_FETCH_BYTES
            ));
        }
        // Pre-parse so an unprotected secret can be refused
        // (or protected) before anything merges.
        let mut probe = Keyring::new();
        let report = probe.import(data).map_err(|e| e.to_string())?;
        let has_secret = probe.keys.iter().any(|k| k.has_secret());
        if has_secret && self.passphrase.chars().count() < 8 {
            return Err(
                "That file contains a secret key. Type a passphrase (8+ characters) in the \
                 import form so it can be stored protected, or import the public key instead."
                    .into(),
            );
        }
        if has_secret {
            for key in &mut probe.keys {
                protect_key(key, self.passphrase.as_bytes()).map_err(|e| e.to_string())?;
            }
            // Re-import the protected form into the real ring.
            let text = probe.export_keyring(false).map_err(|e| e.to_string())?;
            // export_keyring adds trust lines; import() reads
            // the armor blocks and ignores the rest.
            let real = keyring.import(text.as_bytes()).map_err(|e| e.to_string())?;
            self.passphrase.clear();
            self.mode = KeyFormMode::List;
            return Ok(format!(
                "Imported own key material ({} added, {} updated), stored passphrase-protected.",
                real.added, real.updated
            ));
        }
        let real = keyring.import(data).map_err(|e| e.to_string())?;
        let _ = report;
        self.mode = KeyFormMode::List;
        Ok(format!(
            "Imported {} key(s), {} updated. Imported peer keys stay unverified until you check a fingerprint out of band.",
            real.added, real.updated
        ))
    }

    /// First lookup click: build the plan and arm it, showing
    /// the exact URL. No network request is made.
    pub fn arm_lookup(&mut self) -> Result<KeyLookupPlan, String> {
        let plan = plan_key_lookup(&self.lookup_query, self.lookup_source, None, false)?;
        self.lookup_armed_url = Some(plan.url.clone());
        self.lookup_confirmed = false;
        Ok(plan)
    }

    /// Second lookup click: confirm the armed URL. Fails if
    /// nothing is armed or the query changed since arming.
    pub fn confirm_lookup(&mut self) -> Result<KeyLookupPlan, String> {
        let Some(armed) = self.lookup_armed_url.clone() else {
            return Err("Arm the lookup first so you can review the exact URL.".into());
        };
        let plan = plan_key_lookup(&self.lookup_query, self.lookup_source, None, true)?;
        if plan.url != armed {
            self.lookup_armed_url = None;
            self.lookup_confirmed = false;
            return Err(
                "Lookup query changed since it was armed; review the new URL and confirm again."
                    .into(),
            );
        }
        self.lookup_confirmed = true;
        Ok(plan)
    }
}

// ------------------------------------------------------------ Leap-17: HTTPS fetch

/// Largest key-lookup response accepted (WKD/keyserver).
pub const MAX_KEY_FETCH_BYTES: usize = 1024 * 1024;
/// Redirects followed during a key lookup (HTTPS only).
pub const MAX_KEY_FETCH_REDIRECTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl KeyFetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport seam for key lookups: production is
/// [`HttpsKeyFetchTransport`]; tests script responses.
/// Implementations must refuse non-HTTPS URLs.
pub trait KeyFetchTransport {
    fn get(&self, url: &str) -> Result<KeyFetchResponse, String>;
}

/// Production transport: HTTPS only over the foundation TLS
/// client with system trust roots, capped response,
/// `Connection: close`, no cookies/auth/referrer — the only
/// information sent is the lookup URL itself, which is why
/// the caller gates on user confirmation.
pub struct HttpsKeyFetchTransport;

impl KeyFetchTransport for HttpsKeyFetchTransport {
    fn get(&self, url: &str) -> Result<KeyFetchResponse, String> {
        use std::io::{Read, Write};
        let (host, port, path) = parse_key_https_url(url)?;
        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(std::time::Duration::from_secs(20));
        let mut stream = foundation::tls_client::TlsStream::connect(&host, port, &cfg)
            .map_err(|e| format!("connecting to {host}: {e}"))?;
        stream
            .write_all(build_key_get_request(&host, &path).as_bytes())
            .map_err(|e| format!("sending key lookup to {host}: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("sending key lookup to {host}: {e}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_KEY_FETCH_BYTES + 64 * 1024 {
                        return Err(format!(
                            "key lookup response exceeds the {}-byte cap",
                            MAX_KEY_FETCH_BYTES
                        ));
                    }
                }
                Err(e) => return Err(format!("reading key lookup response: {e}")),
            }
        }
        parse_key_http_response(&raw)
    }
}

pub fn parse_key_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "key lookup must be an https:// URL (plain HTTP refused)".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("key lookup URL must not carry credentials".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| "bad port in key lookup URL".to_string())?,
        ),
        None => (authority.to_string(), 443),
    };
    // DNS label rules, not just a character whitelist: "..",
    // "-x.example", "x-.example", and over-long labels are
    // not hosts a key lookup should ever dial. One trailing
    // dot (FQDN root) is legitimate and kept.
    let labels: Vec<&str> = host.strip_suffix('.').unwrap_or(&host).split('.').collect();
    if host.len() > 253
        || labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return Err(format!("{host:?} is not a valid key lookup host"));
    }
    if path.chars().any(|c| c.is_control() || c == ' ') {
        return Err("key lookup URL path is not usable".into());
    }
    Ok((host, port, path.to_string()))
}

pub fn build_key_get_request(host: &str, path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n\
         Accept: application/pgp-keys, application/octet-stream, text/plain\r\n\
         User-Agent: CrabbyMail\r\nConnection: close\r\n\r\n"
    )
}

/// Parse an HTTP/1.1 response with a binary body (WKD keys
/// are binary packets), handling chunked encoding and
/// Content-Length. Oversized bodies are refused.
pub fn parse_key_http_response(raw: &[u8]) -> Result<KeyFetchResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "key lookup returned a malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let rest = &raw[split + 4..];
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked_bytes(rest)?
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        if len > MAX_KEY_FETCH_BYTES {
            return Err(format!(
                "key lookup response exceeds the {}-byte cap",
                MAX_KEY_FETCH_BYTES
            ));
        }
        rest[..len.min(rest.len())].to_vec()
    } else {
        rest.to_vec()
    };
    if body.len() > MAX_KEY_FETCH_BYTES {
        return Err(format!(
            "key lookup response exceeds the {}-byte cap",
            MAX_KEY_FETCH_BYTES
        ));
    }
    Ok(KeyFetchResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked key lookup response".to_string())?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "malformed chunk size in key lookup response".to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err("truncated chunked key lookup response".into());
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() > MAX_KEY_FETCH_BYTES {
            return Err(format!(
                "key lookup response exceeds the {}-byte cap",
                MAX_KEY_FETCH_BYTES
            ));
        }
        rest = rest[size..].strip_prefix(b"\r\n").unwrap_or(&rest[size..]);
    }
    Ok(out)
}

/// Resolve a redirect `Location` against the current URL.
/// Only HTTPS targets are accepted; relative locations stay
/// on the same host.
pub fn resolve_key_redirect(current_url: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.starts_with("https://") {
        parse_key_https_url(location)?;
        return Ok(location.to_string());
    }
    if location.contains("://") {
        return Err(format!(
            "key lookup redirect to {location:?} refused: HTTPS only"
        ));
    }
    let (host, port, _path) = parse_key_https_url(current_url)?;
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    if let Some(path) = location.strip_prefix('/') {
        Ok(format!("https://{authority}/{path}"))
    } else {
        Err(format!(
            "key lookup redirect {location:?} is not an absolute HTTPS URL or path"
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLookupAttempt {
    pub source: LookupSource,
    pub url: String,
    pub outcome: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLookupFetchReport {
    pub fingerprint: String,
    pub source: LookupSource,
    pub url: String,
    pub attempts: Vec<KeyLookupAttempt>,
    pub detail: String,
}

/// Fetch one confirmed plan and import the validated key
/// (unverified). Refuses outright when the plan is not
/// user-confirmed — this is the single network entry point
/// for lookups, so the privacy gate cannot be bypassed by a
/// caller forgetting to check.
pub fn fetch_key_lookup(
    plan: &KeyLookupPlan,
    transport: &dyn KeyFetchTransport,
    keyring: &mut Keyring,
    now_unix: u32,
) -> Result<KeyLookupFetchReport, String> {
    if !plan.user_confirmed {
        return Err("key lookup was not user-confirmed; no network request was made".into());
    }
    let mut url = plan.url.clone();
    let mut attempts = Vec::new();
    for hop in 0..=MAX_KEY_FETCH_REDIRECTS {
        let response = transport.get(&url)?;
        match response.status {
            200 => {
                if response.body.is_empty() {
                    return Err(format!(
                        "{} returned an empty key response; nothing imported",
                        plan.source.label()
                    ));
                }
                let fingerprint = import_fetched_key(plan, &response.body, keyring, now_unix)
                    .map_err(|e| e.to_string())?;
                attempts.push(KeyLookupAttempt {
                    source: plan.source,
                    url: url.clone(),
                    outcome: "key fetched and validated".into(),
                });
                return Ok(KeyLookupFetchReport {
                    fingerprint: fingerprint.clone(),
                    source: plan.source,
                    url,
                    attempts,
                    detail: format!(
                        "Fetched key {fingerprint} via {} and imported it unverified. \
                         Verify the fingerprint out of band before trusting it.",
                        plan.source.label()
                    ),
                });
            }
            301 | 302 | 303 | 307 | 308 => {
                if hop == MAX_KEY_FETCH_REDIRECTS {
                    return Err(format!(
                        "key lookup exceeded {MAX_KEY_FETCH_REDIRECTS} redirects; nothing imported"
                    ));
                }
                let location = response
                    .header("location")
                    .ok_or_else(|| "key lookup redirect carried no Location".to_string())?;
                url = resolve_key_redirect(&url, location)?;
                attempts.push(KeyLookupAttempt {
                    source: plan.source,
                    url: url.clone(),
                    outcome: format!("redirect ({})", response.status),
                });
            }
            404 => {
                return Err(format!(
                    "no key found via {} for {} (HTTP 404); nothing imported",
                    plan.source.label(),
                    plan.query
                ));
            }
            status => {
                return Err(format!(
                    "{} lookup for {} failed with HTTP {status}; nothing imported",
                    plan.source.label(),
                    plan.query
                ));
            }
        }
    }
    Err("key lookup redirect loop; nothing imported".into())
}

/// The ordered fallback chain for an email query: WKD
/// advanced, WKD direct, then the keyserver. Fingerprint
/// queries only make sense on the keyserver.
pub fn plan_key_lookup_chain(
    query: &str,
    server: Option<&str>,
    user_confirmed: bool,
) -> Result<Vec<KeyLookupPlan>, String> {
    let trimmed = query.trim();
    let is_fpr = trimmed.len() >= 16 && trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == ' ');
    if is_fpr {
        return Ok(vec![plan_key_lookup(
            trimmed,
            LookupSource::Keyserver,
            server,
            user_confirmed,
        )?]);
    }
    Ok(vec![
        plan_key_lookup(trimmed, LookupSource::WkdAdvanced, None, user_confirmed)?,
        plan_key_lookup(trimmed, LookupSource::WkdDirect, None, user_confirmed)?,
        plan_key_lookup(trimmed, LookupSource::Keyserver, server, user_confirmed)?,
    ])
}

/// Fetch with fallback: try each confirmed plan in order,
/// continuing past not-found/transport failures and
/// reporting every attempt. Validation failures (wrong key
/// returned) also fall through to the next source, but the
/// final error names all of them — nothing is imported
/// unless one source returns a key that validates.
pub fn fetch_key_lookup_chain(
    plans: &[KeyLookupPlan],
    transport: &dyn KeyFetchTransport,
    keyring: &mut Keyring,
    now_unix: u32,
) -> Result<KeyLookupFetchReport, String> {
    if plans.is_empty() {
        return Err("no key lookup plans to fetch".into());
    }
    if plans.iter().any(|p| !p.user_confirmed) {
        return Err("key lookup was not user-confirmed; no network request was made".into());
    }
    let mut attempts: Vec<KeyLookupAttempt> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for plan in plans {
        match fetch_key_lookup(plan, transport, keyring, now_unix) {
            Ok(mut report) => {
                attempts.extend(report.attempts.drain(..));
                report.attempts = attempts;
                return Ok(report);
            }
            Err(e) => {
                attempts.push(KeyLookupAttempt {
                    source: plan.source,
                    url: plan.url.clone(),
                    outcome: e.clone(),
                });
                errors.push(format!("{}: {e}", plan.source.label()));
            }
        }
    }
    Err(format!(
        "key lookup found no usable key ({})",
        errors.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{
        build_autocrypt_header, decrypt_encrypted_mime, generate_key, verify_signed_mime,
        SigVerdictKind,
    };
    use crate::{Address, Flags};

    const NOW: u32 = 1_800_000_000;

    fn msg(from: &str, to: &[&str], autocrypt: Option<String>, gossip: Vec<String>) -> Message {
        Message {
            id: "m1".into(),
            account_id: "a".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(None, from),
            to: to.iter().map(|e| Address::new(None, e)).collect(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "hi".into(),
            date_unix: NOW as i64,
            body_text: "hello".into(),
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
            autocrypt,
            autocrypt_gossip: gossip,
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    #[test]
    fn harvest_imports_peer_key_unverified_and_tracks_preference() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let header = build_autocrypt_header(&peer, "peer@example.com", true).unwrap();
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        let m = msg(
            "peer@example.com",
            &["me@example.com"],
            Some(header),
            vec![],
        );
        let out = harvest_message(&m, &mut ring, &mut peers, NOW);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].action, HarvestAction::Imported);
        assert!(out[0].prefer_encrypt);
        let imported = ring.by_email("peer@example.com");
        assert_eq!(imported.len(), 1);
        assert_eq!(
            imported[0].trust,
            KeyTrust::Unknown,
            "harvest is unverified"
        );
        assert!(!imported[0].has_secret());
        assert!(ring.encryption_key_for("peer@example.com", NOW).is_some());
        let state = peers.peer("peer@example.com").unwrap();
        assert!(state.prefer_encrypt && !state.via_gossip);
        // Idempotent re-harvest refreshes, never duplicates.
        let out2 = harvest_message(&m, &mut ring, &mut peers, NOW);
        assert_eq!(out2[0].action, HarvestAction::Refreshed);
        assert_eq!(ring.keys.len(), 1);
        // Peer state persists.
        let back = AutocryptPeers::deserialize(&peers.serialize());
        assert_eq!(back, peers);
    }

    #[test]
    fn harvest_rejects_addr_mismatch_and_secret_and_own_key() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let header = build_autocrypt_header(&peer, "peer@example.com", false).unwrap();
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        // Sender plants a key claiming to be someone else.
        let m = msg(
            "attacker@example.com",
            &["me@example.com"],
            Some(header),
            vec![],
        );
        let out = harvest_message(&m, &mut ring, &mut peers, NOW);
        assert_eq!(out[0].action, HarvestAction::Rejected);
        assert!(ring.keys.is_empty() && peers.peers.is_empty());

        // Own key echoed back must not merge/downgrade.
        let own = generate_key("Me", "me@example.com", NOW - 100, 0).unwrap();
        let own_header = build_autocrypt_header(&own, "me@example.com", true).unwrap();
        ring.import(
            crate::openpgp::export_secret_key(&own, true)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let m2 = msg(
            "me@example.com",
            &["peer@example.com"],
            Some(own_header),
            vec![],
        );
        let out2 = harvest_message(&m2, &mut ring, &mut peers, NOW);
        assert_eq!(out2[0].action, HarvestAction::Rejected);
        assert_eq!(ring.keys[0].trust, KeyTrust::Own);
    }

    #[test]
    fn harvest_gossip_only_for_recipients() {
        let cc_peer = generate_key("Cc", "cc@example.com", NOW - 100, 0).unwrap();
        let gossip = build_autocrypt_header(&cc_peer, "cc@example.com", false).unwrap();
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        // cc@example.com is not a recipient here.
        let m = msg(
            "peer@example.com",
            &["me@example.com"],
            None,
            vec![gossip.clone()],
        );
        let out = harvest_message(&m, &mut ring, &mut peers, NOW);
        assert_eq!(out[0].action, HarvestAction::Rejected);
        assert!(ring.keys.is_empty());
        // As a recipient it harvests, marked via_gossip.
        let m2 = msg(
            "peer@example.com",
            &["me@example.com", "cc@example.com"],
            None,
            vec![gossip],
        );
        let out2 = harvest_message(&m2, &mut ring, &mut peers, NOW);
        assert_eq!(out2[0].action, HarvestAction::Imported);
        assert!(peers.peer("cc@example.com").unwrap().via_gossip);
    }

    #[test]
    fn recommendation_table() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let header = build_autocrypt_header(&peer, "peer@example.com", true).unwrap();
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        let m = msg(
            "peer@example.com",
            &["me@example.com"],
            Some(header),
            vec![],
        );
        harvest_message(&m, &mut ring, &mut peers, NOW);
        let rcpts = vec!["peer@example.com".to_string()];
        assert_eq!(
            encryption_recommendation(&rcpts, true, &ring, &peers, NOW),
            EncryptionRecommendation::Encrypt
        );
        assert_eq!(
            encryption_recommendation(&rcpts, false, &ring, &peers, NOW),
            EncryptionRecommendation::Discourage
        );
        assert_eq!(
            encryption_recommendation(
                &["nobody@example.com".to_string()],
                true,
                &ring,
                &peers,
                NOW
            ),
            EncryptionRecommendation::Disable
        );
        assert_eq!(
            encryption_recommendation(&[], true, &ring, &peers, NOW),
            EncryptionRecommendation::Disable
        );
    }

    #[test]
    fn compose_pgp_mime_signed_and_encrypted_round_trip() {
        let own = generate_key("Me", "me@example.com", NOW - 100, 0).unwrap();
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(export_public_key(&own).as_bytes()).unwrap();
        ring.import(export_public_key(&peer).as_bytes()).unwrap();
        let att = Attachment::with_data("notes.txt", "text/plain", b"secret notes".to_vec());

        // Signed: attachments inside the signed inner part.
        let (ctype, body) =
            build_compose_pgp_mime("hello peer", &[att.clone()], Some(&own), None, NOW).unwrap();
        assert!(ctype.starts_with("multipart/signed"), "{ctype}");
        assert!(body.contains("application/pgp-signature"));
        let raw = format!("From: me@example.com\r\nContent-Type: {ctype}\r\n\r\n{body}");
        let verdict = verify_signed_mime(&raw, &ring, NOW).unwrap();
        assert_eq!(verdict.kind, SigVerdictKind::Valid, "{}", verdict.detail);

        // Encrypted + signed: attachment bytes must not leak.
        let (ctype2, body2) =
            build_compose_pgp_mime("hello peer", &[att], Some(&own), Some(&[&peer]), NOW).unwrap();
        assert!(ctype2.starts_with("multipart/encrypted"), "{ctype2}");
        assert!(!body2.contains("secret notes"));
        assert!(!body2.contains("notes.txt"), "filename inside envelope");
        let raw2 = format!("From: me@example.com\r\nContent-Type: {ctype2}\r\n\r\n{body2}");
        let mut peer_ring = Keyring::new();
        peer_ring
            .import(
                crate::openpgp::export_secret_key(&peer, true)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        peer_ring
            .import(export_public_key(&own).as_bytes())
            .unwrap();
        let decrypted = decrypt_encrypted_mime(&raw2, &peer_ring, None, NOW).unwrap();
        let inner = String::from_utf8_lossy(&decrypted.data);
        assert!(inner.contains("hello peer"), "{inner}");
        assert!(inner.contains("notes.txt"), "{inner}");
        assert_eq!(decrypted.signatures.len(), 1);
        assert_eq!(decrypted.signatures[0].kind, SigVerdictKind::Valid);

        // Missing keys refuse, never cleartext-fallback.
        assert!(build_compose_pgp_mime("x", &[], None, None, NOW).is_err());
        assert!(build_compose_pgp_mime("x", &[], None, Some(&[]), NOW).is_err());
        let err = resolve_recipient_keys(&ring, &["ghost@example.com".into()], NOW).unwrap_err();
        assert!(err.contains("ghost@example.com"), "{err}");
    }

    #[test]
    fn key_manager_rules() {
        let own = generate_key("Me", "me@example.com", NOW - 100, 0).unwrap();
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(
            crate::openpgp::export_secret_key(&own, true)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        ring.import(export_public_key(&peer).as_bytes()).unwrap();
        let rows = key_rows(&ring, NOW);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].has_secret, "own key first");
        assert!(rows[0].fingerprint_grouped.contains(' '));

        let mut mgr = KeyManager::new();
        // Own key cannot be unverified/verified-toggled.
        assert!(!mgr.apply(KeyAction::Unverify, &mut ring, NOW));
        // Export never carries secret material.
        assert!(!mgr.apply(KeyAction::ExportPublic, &mut ring, NOW));
        let exported = mgr.exported_public_key.clone().unwrap();
        assert!(exported.contains("PUBLIC KEY"));
        assert!(!exported.contains("PRIVATE KEY"));
        // Leap-18: Verify opens the ceremony and marks
        // nothing; only an exact typed fingerprint + method
        // + acknowledgement confirms.
        mgr.select(1, 2);
        assert!(!mgr.apply(KeyAction::Verify, &mut ring, NOW));
        assert!(mgr.verify.is_some());
        assert_eq!(
            ring.by_email("peer@example.com")[0].trust,
            KeyTrust::Unknown,
            "one click must not verify"
        );
        assert!(
            !mgr.confirm_verify(&mut ring, NOW),
            "empty typed fingerprint"
        );
        let fpr = ring.by_email("peer@example.com")[0].fingerprint_hex();
        mgr.verify.as_mut().unwrap().push_text(&fpr[16..]);
        assert!(
            !mgr.confirm_verify(&mut ring, NOW),
            "key ID alone is not enough"
        );
        mgr.verify.as_mut().unwrap().typed.clear();
        // Wrong full fingerprint (flip last digit).
        let mut wrong = fpr.clone();
        wrong.replace_range(39..40, if fpr.ends_with('0') { "1" } else { "0" });
        mgr.verify.as_mut().unwrap().push_text(&wrong);
        mgr.verify.as_mut().unwrap().acknowledged = true;
        assert!(!mgr.confirm_verify(&mut ring, NOW));
        assert!(mgr.notice.contains("does not match"), "{}", mgr.notice);
        // Exact grouped fingerprint, but acknowledgement off.
        mgr.verify.as_mut().unwrap().typed.clear();
        mgr.verify.as_mut().unwrap().acknowledged = false;
        let grouped =
            fingerprint_grouped(&ring.by_email("peer@example.com")[0].primary.fingerprint);
        mgr.verify
            .as_mut()
            .unwrap()
            .push_text(&grouped.to_ascii_lowercase());
        assert!(!mgr.confirm_verify(&mut ring, NOW));
        assert!(mgr.notice.contains("acknowledgement"), "{}", mgr.notice);
        mgr.verify.as_mut().unwrap().cycle_method();
        mgr.verify.as_mut().unwrap().toggle_acknowledged();
        assert!(mgr.confirm_verify(&mut ring, NOW), "{}", mgr.notice);
        assert!(mgr.verify.is_none());
        assert_eq!(
            ring.by_email("peer@example.com")[0].trust,
            KeyTrust::Verified
        );
        let record = mgr.trust_records.get(&fpr).expect("provenance recorded");
        assert_eq!(record.method, VerificationMethod::VoiceCall);
        assert_eq!(record.emails, vec!["peer@example.com".to_string()]);
        let rows = key_rows_with_trust(&ring, NOW, &mgr.trust_records);
        assert_eq!(rows[1].trust_label, "verified");
        assert!(
            rows[1].trust_detail.contains("voice call"),
            "{}",
            rows[1].trust_detail
        );
        assert!(mgr.apply(KeyAction::Unverify, &mut ring, NOW));
        assert!(
            mgr.trust_records.get(&fpr).is_none(),
            "unverify drops the record"
        );
        assert_eq!(
            ring.by_email("peer@example.com")[0].trust,
            KeyTrust::Unknown
        );
        // Removal needs the arm step.
        assert!(!mgr.apply(KeyAction::Remove, &mut ring, NOW));
        assert_eq!(ring.keys.len(), 2, "first Remove only arms");
        assert!(mgr.apply(KeyAction::Remove, &mut ring, NOW));
        assert_eq!(ring.keys.len(), 1);
    }

    #[test]
    fn wkd_and_keyserver_plans_and_validation() {
        // Known WKD vector: SHA-1("joe") z-base-32.
        let url = wkd_url("Joe.Doe@Example.COM", true).unwrap();
        assert!(
            url.starts_with(
                "https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/"
            ),
            "{url}"
        );
        assert!(url.ends_with("?l=joe.doe"), "{url}");
        let direct = wkd_url("joe.doe@example.com", false).unwrap();
        assert!(direct.starts_with("https://example.com/.well-known/openpgpkey/hu/"));
        assert_eq!(
            url.split("/hu/").nth(1).unwrap().split('?').next(),
            direct.split("/hu/").nth(1).unwrap().split('?').next(),
            "same local-part hash"
        );
        assert!(wkd_url("not-an-address", true).is_none());
        assert!(wkd_url("a@nodot", true).is_none());

        let plan =
            plan_key_lookup("peer@example.com", LookupSource::WkdAdvanced, None, false).unwrap();
        assert!(plan.transport_gate.contains("No network request"));
        // Unconfirmed plan cannot import fetched material.
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        assert!(
            import_fetched_key(&plan, export_public_key(&peer).as_bytes(), &mut ring, NOW).is_err()
        );
        assert!(ring.keys.is_empty());
        // Confirmed + matching address imports unverified.
        let confirmed =
            plan_key_lookup("peer@example.com", LookupSource::WkdAdvanced, None, true).unwrap();
        let fpr = import_fetched_key(
            &confirmed,
            export_public_key(&peer).as_bytes(),
            &mut ring,
            NOW,
        )
        .unwrap();
        assert_eq!(fpr, peer.fingerprint_hex());
        assert_eq!(ring.keys[0].trust, KeyTrust::Unknown);
        // Wrong key for the query is refused.
        let other = generate_key("Other", "other@example.com", NOW - 100, 0).unwrap();
        let mut ring2 = Keyring::new();
        assert!(import_fetched_key(
            &confirmed,
            export_public_key(&other).as_bytes(),
            &mut ring2,
            NOW
        )
        .is_err());
        assert!(ring2.keys.is_empty());
        // Fingerprint keyserver plan + mismatch refusal.
        let ks = plan_key_lookup(
            &peer.fingerprint_hex(),
            LookupSource::Keyserver,
            Some("keys.openpgp.org"),
            true,
        )
        .unwrap();
        assert!(ks.url.contains("search=0x"), "{}", ks.url);
        let mut ring3 = Keyring::new();
        assert!(
            import_fetched_key(&ks, export_public_key(&other).as_bytes(), &mut ring3, NOW).is_err()
        );
        assert!(plan_key_lookup(
            "peer@example.com",
            LookupSource::Keyserver,
            Some("bad host!"),
            true
        )
        .is_err());
    }

    #[test]
    fn keyserver_index_parse() {
        let text = "info:1:2\n\
                    pub:ABCDEF0123456789:22:256:1700000000::r\n\
                    uid:Peer%20%3Cpeer%40example.com%3E:1700000000::\n\
                    pub:1234567890ABCDEF:1:4096:1600000000:1900000000:\n\
                    uid:Other:1600000000::\n";
        let entries = parse_keyserver_index(text);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].revoked);
        assert_eq!(entries[0].user_ids[0], "Peer <peer@example.com>");
        assert_eq!(entries[1].expires_unix, Some(1900000000));
    }
    #[test]
    fn stored_autocrypt_header_parse_and_store_round_trip() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let header = build_autocrypt_header(&peer, "peer@example.com", true).unwrap();
        // Folded as a real sender would emit it.
        let folded = header.replace("; keydata=", ";\r\n keydata=");
        let raw = format!(
            "From: Peer <peer@example.com>\r\nTo: me@example.com\r\nSubject: hi\r\n\
             Autocrypt: {folded}\r\n\
             Autocrypt-Gossip: addr=cc@example.com; keydata=AAAA\r\n\r\nhello\r\n"
        );
        let parsed = crate::parse_mime_message(&raw);
        assert!(parsed.autocrypt.is_some(), "header field captured");
        assert_eq!(parsed.autocrypt_gossip.len(), 1);
        let mut stored = parsed.into_message("a", "inbox", NOW as i64);
        stored.id = "m-auto".into();
        // Harvest from the stored field (receipt path).
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        let out = harvest_message(&stored, &mut ring, &mut peers, NOW);
        assert_eq!(out[0].action, HarvestAction::Imported, "{}", out[0].detail);
        // Store round-trip keeps both header fields.
        let mut store = crate::MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        stored.account_id = acc;
        store.messages.push(stored);
        let back = crate::MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.messages[0].autocrypt, store.messages[0].autocrypt);
        assert_eq!(back.messages[0].autocrypt_gossip.len(), 1);
        // Oversized header values are dropped at parse time.
        let huge = format!(
            "From: peer@example.com\r\nAutocrypt: addr=peer@example.com; keydata={}\r\n\r\nx",
            "A".repeat(20_000)
        );
        assert_eq!(crate::parse_mime_message(&huge).autocrypt, None);
    }

    #[test]
    fn preference_toggle_persists_and_defaults_off() {
        let pref = AutocryptPreference::default();
        assert!(!pref.prefer_encrypt);
        assert_eq!(pref.header_value(), "nopref");
        let on = pref.toggled();
        assert_eq!(on.header_value(), "mutual");
        assert_eq!(AutocryptPreference::deserialize(&on.serialize()), on);
        assert_eq!(
            AutocryptPreference::deserialize("garbage\n"),
            AutocryptPreference::default()
        );
    }

    #[test]
    fn watermark_skips_unchanged_and_reharvests_changed() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let header = build_autocrypt_header(&peer, "peer@example.com", true).unwrap();
        let m = msg(
            "peer@example.com",
            &["me@example.com"],
            Some(header.clone()),
            vec![],
        );
        let mut ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        let mut wm = HarvestWatermark::new();
        let out = harvest_store_watermarked(
            std::slice::from_ref(&m),
            &mut ring,
            &mut peers,
            &mut wm,
            NOW,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(wm.harvested_total, 1);
        // Second sweep: skipped, no outcomes, no duplicate key.
        let out2 = harvest_store_watermarked(
            std::slice::from_ref(&m),
            &mut ring,
            &mut peers,
            &mut wm,
            NOW,
        );
        assert!(out2.is_empty());
        assert_eq!(wm.skipped_total, 1);
        assert_eq!(ring.keys.len(), 1);
        // Persistence round trip keeps the skip behavior.
        let mut wm2 = HarvestWatermark::deserialize(&wm.serialize());
        assert_eq!(wm2.len(), 1);
        assert!(harvest_store_watermarked(
            std::slice::from_ref(&m),
            &mut ring,
            &mut peers,
            &mut wm2,
            NOW
        )
        .is_empty());
        // Changed header (preference flip) re-harvests.
        let header2 = build_autocrypt_header(&peer, "peer@example.com", false).unwrap();
        assert_ne!(header, header2);
        let m2 = msg(
            "peer@example.com",
            &["me@example.com"],
            Some(header2),
            vec![],
        );
        let out3 = harvest_store_watermarked(&[m2], &mut ring, &mut peers, &mut wm, NOW);
        assert_eq!(out3.len(), 1);
        assert_eq!(out3[0].action, HarvestAction::Refreshed);
        assert!(!peers.peer("peer@example.com").unwrap().prefer_encrypt);
    }

    #[test]
    fn pager_pages_and_keeps_selection_visible() {
        let mut pager = KeyPager::default();
        assert_eq!(pager.page_count(14), 3);
        assert_eq!(pager.range(14), (0, 6));
        assert!(pager.next_page(14));
        assert_eq!(pager.range(14), (6, 12));
        assert!(pager.next_page(14));
        assert_eq!(pager.range(14), (12, 14));
        assert!(!pager.next_page(14));
        assert!(pager.label(14).contains("Page 3 of 3"));
        pager.ensure_visible(0, 14);
        assert_eq!(pager.page, 0);
        pager.ensure_visible(13, 14);
        assert_eq!(pager.page, 2);
        // Shrinking total clamps instead of stranding.
        pager.clamp(2);
        assert_eq!(pager.page, 0);
        assert_eq!(pager.label(0), "No keys");
    }

    #[test]
    fn form_generate_and_import_rules() {
        let mut ring = Keyring::new();
        let mut form = KeyFormState::default();
        form.open(KeyFormMode::Generate, Some("me@example.com"));
        assert_eq!(form.email, "me@example.com");
        form.name = "Me".into();
        form.passphrase = "short".into();
        assert!(
            form.generate_into(&mut ring, NOW).is_err(),
            "weak passphrase"
        );
        form.passphrase = "correct horse battery".into();
        // Masked field never shows the passphrase.
        form.field = 2;
        assert!(!form.field_value(2).contains("correct"));
        let fpr = form.generate_into(&mut ring, NOW).unwrap();
        assert_eq!(form.mode, KeyFormMode::List);
        assert!(form.passphrase.is_empty(), "passphrase cleared");
        let own = ring.by_fingerprint(&fpr).unwrap();
        assert!(own.has_secret());
        // Protected at rest: keyring export succeeds.
        assert!(ring.export_keyring(false).is_ok());
        // Second own key for same address refused.
        form.open(KeyFormMode::Generate, Some("me@example.com"));
        form.name = "Me Again".into();
        form.passphrase = "another passphrase".into();
        assert!(form.generate_into(&mut ring, NOW).is_err());

        // Import a peer public key: unverified.
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut form2 = KeyFormState::default();
        form2.open(KeyFormMode::Import, None);
        let summary = form2
            .import_bytes_into(export_public_key(&peer).as_bytes(), &mut ring)
            .unwrap();
        assert!(summary.contains("unverified"), "{summary}");
        assert_eq!(
            ring.by_email("peer@example.com")[0].trust,
            KeyTrust::Unknown
        );
        // Unprotected secret import without passphrase refused.
        let other = generate_key("Other", "other@example.com", NOW - 100, 0).unwrap();
        let secret = crate::openpgp::export_secret_key(&other, true).unwrap();
        let mut form3 = KeyFormState::default();
        form3.open(KeyFormMode::Import, None);
        assert!(form3
            .import_bytes_into(secret.as_bytes(), &mut ring)
            .is_err());
        assert!(ring.by_email("other@example.com").is_empty());
        // With a passphrase it imports protected.
        form3.passphrase = "import passphrase".into();
        form3
            .import_bytes_into(secret.as_bytes(), &mut ring)
            .unwrap();
        assert!(ring.by_email("other@example.com")[0].has_secret());
        assert!(ring.export_keyring(false).is_ok());
    }

    struct ScriptedTransport {
        responses: std::cell::RefCell<Vec<(String, Result<KeyFetchResponse, String>)>>,
        calls: std::cell::RefCell<Vec<String>>,
    }
    impl ScriptedTransport {
        fn new(responses: Vec<(String, Result<KeyFetchResponse, String>)>) -> Self {
            ScriptedTransport {
                responses: std::cell::RefCell::new(responses),
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }
    }
    impl KeyFetchTransport for ScriptedTransport {
        fn get(&self, url: &str) -> Result<KeyFetchResponse, String> {
            self.calls.borrow_mut().push(url.to_string());
            let mut responses = self.responses.borrow_mut();
            if let Some(pos) = responses.iter().position(|(u, _)| u == url) {
                let (_, result) = responses.remove(pos);
                result
            } else {
                Ok(KeyFetchResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: Vec::new(),
                })
            }
        }
    }

    fn ok_response(body: Vec<u8>) -> Result<KeyFetchResponse, String> {
        Ok(KeyFetchResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/pgp-keys".into())],
            body,
        })
    }

    #[test]
    fn fetch_requires_confirmation_and_validates() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let plan =
            plan_key_lookup("peer@example.com", LookupSource::WkdAdvanced, None, false).unwrap();
        let transport = ScriptedTransport::new(vec![(
            plan.url.clone(),
            ok_response(export_public_key(&peer).into_bytes()),
        )]);
        let mut ring = Keyring::new();
        // Unconfirmed: refused before any network call.
        assert!(fetch_key_lookup(&plan, &transport, &mut ring, NOW).is_err());
        assert!(transport.calls.borrow().is_empty(), "no request made");
        // Confirmed: fetched, validated, imported unverified.
        let plan =
            plan_key_lookup("peer@example.com", LookupSource::WkdAdvanced, None, true).unwrap();
        let report = fetch_key_lookup(&plan, &transport, &mut ring, NOW).unwrap();
        assert_eq!(report.fingerprint, peer.fingerprint_hex());
        assert_eq!(
            ring.by_email("peer@example.com")[0].trust,
            KeyTrust::Unknown
        );
        // Wrong key for the address: refused, not imported.
        let other = generate_key("Other", "other@example.com", NOW - 100, 0).unwrap();
        let transport2 = ScriptedTransport::new(vec![(
            plan.url.clone(),
            ok_response(export_public_key(&other).into_bytes()),
        )]);
        let mut ring2 = Keyring::new();
        assert!(fetch_key_lookup(&plan, &transport2, &mut ring2, NOW).is_err());
        assert!(ring2.keys.is_empty());
    }

    #[test]
    fn fetch_chain_falls_back_and_follows_https_redirects() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let plans = plan_key_lookup_chain("peer@example.com", None, true).unwrap();
        assert_eq!(plans.len(), 3);
        assert_eq!(plans[0].source, LookupSource::WkdAdvanced);
        assert_eq!(plans[1].source, LookupSource::WkdDirect);
        assert_eq!(plans[2].source, LookupSource::Keyserver);
        // Advanced 404s (default), direct redirects to the key.
        let target = "https://example.com/keys/peer.asc".to_string();
        let transport = ScriptedTransport::new(vec![
            (
                plans[1].url.clone(),
                Ok(KeyFetchResponse {
                    status: 302,
                    headers: vec![("Location".into(), target.clone())],
                    body: Vec::new(),
                }),
            ),
            (target, ok_response(export_public_key(&peer).into_bytes())),
        ]);
        let mut ring = Keyring::new();
        let report = fetch_key_lookup_chain(&plans, &transport, &mut ring, NOW).unwrap();
        assert_eq!(report.source, LookupSource::WkdDirect);
        assert!(report.attempts.len() >= 2);
        // Plain-HTTP redirect refused.
        assert!(resolve_key_redirect(&plans[0].url, "http://example.com/k").is_err());
        assert!(parse_key_https_url("http://example.com/k").is_err());
        // All sources failing names every attempt.
        let transport2 = ScriptedTransport::new(vec![]);
        let mut ring2 = Keyring::new();
        let err = fetch_key_lookup_chain(&plans, &transport2, &mut ring2, NOW).unwrap_err();
        assert!(err.contains("Web Key Directory"), "{err}");
        assert!(err.contains("keyserver"), "{err}");
        assert!(ring2.keys.is_empty());
    }

    #[test]
    fn http_response_binary_and_chunked_parse() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/pgp-keys\r\n\
                    Content-Length: 4\r\n\r\n\x99\x01\x02\x03extra";
        let resp = parse_key_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, vec![0x99, 1, 2, 3]);
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                        3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let resp2 = parse_key_http_response(chunked).unwrap();
        assert_eq!(resp2.body, b"abcde".to_vec());
        let req = build_key_get_request("openpgpkey.example.com", "/hu/x?l=peer");
        assert!(req.starts_with("GET /hu/x?l=peer HTTP/1.1\r\n"));
        assert!(!req.contains("Cookie"));
    }

    #[test]
    fn lookup_form_arm_then_confirm() {
        let mut form = KeyFormState::default();
        form.open(KeyFormMode::Lookup, Some("peer@example.com"));
        // Confirm before arm fails.
        assert!(form.confirm_lookup().is_err());
        let plan = form.arm_lookup().unwrap();
        assert!(!plan.user_confirmed);
        assert!(plan.url.contains("openpgpkey.example.com"));
        let confirmed = form.confirm_lookup().unwrap();
        assert!(confirmed.user_confirmed);
        assert_eq!(confirmed.url, plan.url);
        // Editing the query disarms.
        form.push_text("x");
        assert!(!form.lookup_confirmed);
        assert!(form.lookup_armed_url.is_none());
        assert!(form.confirm_lookup().is_err());
    }

    #[test]
    fn verify_ceremony_gates_and_guidance() {
        // Normalization: presentation is not identity, length is.
        assert_eq!(
            normalize_fingerprint_input("0123 4567-89ab:cdef 0123 4567 89ab cdef 0123 4567"),
            Some("0123456789ABCDEF0123456789ABCDEF01234567".into())
        );
        assert!(
            normalize_fingerprint_input("89ABCDEF01234567").is_none(),
            "key ID refused"
        );
        assert!(normalize_fingerprint_input("zzzz456789abcdef0123456789abcdef01234567").is_none());
        assert!(normalize_fingerprint_input("").is_none());
        assert_eq!(fingerprint_chunks("0123456789ABCDEF").len(), 4);

        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(export_public_key(&peer).as_bytes()).unwrap();
        let row = key_rows(&ring, NOW).remove(0);
        let mut ceremony = VerifyCeremony::open(&row).unwrap();
        assert!(ceremony.guidance().contains("key ID"));
        ceremony.push_text(&row.fingerprint[..20]);
        assert!(
            ceremony.guidance().contains("20 hex digits"),
            "{}",
            ceremony.guidance()
        );
        assert_eq!(ceremony.chunk_states()[0], Some(true));
        assert_eq!(ceremony.chunk_states()[9], None);
        ceremony.typed.clear();
        let mut wrong = row.fingerprint.clone();
        wrong.replace_range(
            0..1,
            if row.fingerprint.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        ceremony.push_text(&wrong);
        assert!(
            ceremony.guidance().contains("group 1"),
            "{}",
            ceremony.guidance()
        );
        assert_eq!(ceremony.chunk_states()[0], Some(false));
        // Method cycling covers every label round-trip.
        let mut m = VerificationMethod::InPerson;
        for _ in 0..6 {
            assert_eq!(VerificationMethod::from_label(m.store_label()), Some(m));
            assert!(!m.label().is_empty());
            m = m.cycle();
        }
        assert_eq!(m, VerificationMethod::InPerson);
        // Revoked / expired / own rows refuse to open.
        let mut bad = row.clone();
        bad.revoked = true;
        assert!(VerifyCeremony::open(&bad).unwrap_err().contains("revoked"));
        let mut bad = row.clone();
        bad.expired = true;
        assert!(VerifyCeremony::open(&bad).unwrap_err().contains("expired"));
        let mut bad = row.clone();
        bad.self_sig_valid = false;
        assert!(VerifyCeremony::open(&bad)
            .unwrap_err()
            .contains("self-signature"));
        let mut bad = row.clone();
        bad.has_secret = true;
        assert!(VerifyCeremony::open(&bad).unwrap_err().contains("Own key"));
        let mut bad = row.clone();
        bad.emails.clear();
        assert!(VerifyCeremony::open(&bad).unwrap_err().contains("no email"));
    }

    #[test]
    fn trust_records_round_trip_and_staleness() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(export_public_key(&peer).as_bytes()).unwrap();
        let fpr = ring.keys[0].fingerprint_hex();
        // Unverified + no record.
        let eff = effective_trust(&ring.keys[0], &TrustRecords::default(), NOW);
        assert_eq!(eff.label, "unverified");
        assert!(!eff.fully_verified);
        // Verified flag without provenance is labelled as such.
        ring.keys[0].trust = KeyTrust::Verified;
        let eff = effective_trust(&ring.keys[0], &TrustRecords::default(), NOW);
        assert_eq!(eff.label, "verified (no record)");
        // With a matching record: fully verified, round-trips.
        let mut records = TrustRecords::default();
        records.upsert(TrustRecord {
            fingerprint: fpr.clone(),
            verified_unix: NOW as i64,
            method: VerificationMethod::OfficialWebsite,
            user_id: "Peer <peer@example.com>\todd".into(),
            emails: vec!["peer@example.com".into()],
        });
        let back = TrustRecords::deserialize(&records.serialize());
        assert_eq!(back, records);
        let eff = effective_trust(&ring.keys[0], &back, NOW);
        assert_eq!(eff.label, "verified");
        assert!(eff.fully_verified);
        // Garbage lines never mint records.
        let junk =
            TrustRecords::deserialize("record\tXYZ\t1\tin-person\tA\ta@example.com\nhello\n");
        assert!(junk.records.is_empty());
        // A record for a different email set = new user ID staleness.
        let mut stale = records.clone();
        stale.records[0].emails = vec!["old@example.com".into()];
        let eff = effective_trust(&ring.keys[0], &stale, NOW);
        assert_eq!(eff.label, "verified, new user ID");
        assert!(eff.detail.contains("peer@example.com"), "{}", eff.detail);
        // Prune drops records whose key left the ring.
        let mut orphan = records.clone();
        assert_eq!(orphan.prune_to_keyring(&Keyring::new()), 1);
        assert!(orphan.records.is_empty());
        // Selection change abandons an open ceremony.
        let mut mgr = KeyManager::new();
        let row = key_rows(&ring, NOW).remove(0);
        mgr.verify = Some(VerifyCeremony::open(&row).unwrap());
        mgr.select(0, 2);
        assert!(mgr.verify.is_some(), "same selection keeps ceremony");
        mgr.selected = 0;
        mgr.select(1, 2);
        assert!(mgr.verify.is_none(), "moving selection abandons ceremony");
        mgr.cancel_verify();
    }

    #[test]
    fn recipient_trust_warnings_name_unverified_keys() {
        let peer = generate_key("Peer", "peer@example.com", NOW - 100, 0).unwrap();
        let mut ring = Keyring::new();
        ring.import(export_public_key(&peer).as_bytes()).unwrap();
        let entries = vec!["Peer <peer@example.com>".into(), "ghost@example.com".into()];
        let warnings = recipient_trust_warnings(&ring, &entries, &TrustRecords::default(), NOW);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("unverified"), "{}", warnings[0]);
        assert!(warnings[1].contains("No usable"), "{}", warnings[1]);
        // Fully verified: no warning owed.
        ring.keys[0].trust = KeyTrust::Verified;
        let mut records = TrustRecords::default();
        records.upsert(TrustRecord {
            fingerprint: ring.keys[0].fingerprint_hex(),
            verified_unix: NOW as i64,
            method: VerificationMethod::InPerson,
            user_id: "Peer <peer@example.com>".into(),
            emails: vec!["peer@example.com".into()],
        });
        let warnings = recipient_trust_warnings(&ring, &["peer@example.com".into()], &records, NOW);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
