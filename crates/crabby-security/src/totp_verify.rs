//! Production TOTP verification caller: vault entry -> verify.
//!
//! [`crate::totp`] landed MAC-bound replay persistence
//! (`verify_persistent` / `initialize_replay_state`) with no
//! production caller: the Security Center TOTP card only renders
//! the published RFC 6238 test vector, and the vault page has no
//! master-password entry UI yet, so nothing could unlock a vault
//! and check a user-supplied code. Lock/login are previews with
//! a demo authenticator and no credential backend, so wiring
//! TOTP there would fake an authentication decision. The honest
//! production surface today is therefore headless, in this
//! crate, over the real encrypted vault:
//!
//! ```text
//! crabby-security --totp-enroll <vault-entry-id>   # stdin: master password
//! crabby-security --totp-verify <vault-entry-id>   # stdin: master password, then code
//! ```
//!
//! Contract:
//! - The master password and the code arrive on stdin, never in
//!   argv or the environment (both are visible to other local
//!   processes), and are never logged or echoed in errors or
//!   outcomes. Outcomes carry no code, counter, or secret.
//! - Enrollment is explicit and one-shot: it creates the replay
//!   state and the throttle state beside the vault, refusing to
//!   overwrite either. Verification with missing, corrupt,
//!   foreign, symlinked, oversized or group/other-writable
//!   state fails closed (`Err`); it never re-initializes state
//!   and never accepts a code it could not record.
//! - On acceptance the replay counter is persisted (MAC-bound,
//!   atomic, fsynced — see [`crate::totp`]) *before* `Accepted`
//!   is returned, and the throttle reset is persisted before
//!   returning too. A persistence failure withholds the outcome
//!   as an error even though the code is consumed.
//! - Guessing is throttled across processes, not just within
//!   one: consecutive failures are persisted in a second
//!   MAC-bound state file with the same policy shape as
//!   `crabby-auth`'s lockout (3 free failures, then 5s doubling
//!   to a 300s cap). Attempts during lockout are refused
//!   without checking the code (a correct code is not consumed)
//!   and neither count nor extend the lockout. A one-shot CLI
//!   with only in-memory throttling would be trivially bypassed
//!   by re-invoking it, which is why this state is on disk.
//! - Concurrent verifiers for one entry serialize on a lock
//!   directory around the whole throttle-check + verify +
//!   throttle-update sequence; a verifier that cannot get the
//!   lock fails closed. A stale lock left by a crashed verifier
//!   denies service until an operator removes it (same honest
//!   limit as the replay lock in [`crate::totp`]).
//!
//! Honest limits:
//! - A vault entry stores the base32 TOTP secret plus explicit
//!   parameters ([`crate::vault::TotpParams`]: algorithm,
//!   digits, period) in the versioned payload-v2 schema.
//!   Legacy secret-only (payload-v1) entries mean the otpauth
//!   defaults (SHA-1, 6 digits, 30s) — exactly what this path
//!   verified with before the schema existed — so their
//!   replay/throttle state (bound to algorithm/digits/period)
//!   keeps validating. Changing an entry's parameters makes
//!   existing state foreign and fails closed, like a rename.
//! - The account binding is the entry title (issuer) and
//!   username (account): renaming either makes existing state
//!   foreign and verification fails closed until re-enrollment
//!   with fresh state files. That is deliberate — silently
//!   rebinding replay state is how replay protection gets lost.
//! - stdin echo is not disabled (no terminal backend in this
//!   crate yet): run it in a trusted terminal or pipe from a
//!   password manager. The in-window entry flow
//!   ([`crate::totp_gui`]) reuses this module unchanged and
//!   masks/clears its fields; it adds no second verifier.
//! - State rollback by someone who can snapshot/restore the
//!   whole state directory (or disk) can restore an older
//!   counter/throttle; there is no hardware monotonic counter.
//!   Deleting state denies service by design.

use std::path::{Path, PathBuf};

use crate::totp::{TotpAccount, VerifyOutcome};
use crate::vault::{self, UnlockedVault, VaultEntry};

/// Drift window for verification: one step either side, the
/// usual authenticator tolerance. Wider windows are a guessing
/// oracle; `crate::totp` additionally clamps total drift.
pub const VERIFY_WINDOW_STEPS: u64 = 1;

// Throttle policy, mirroring `crabby-auth`'s `LockoutPolicy`
// defaults (this crate does not depend on `crabby-auth`, and
// the persisted form here must outlive any one process).
const FREE_FAILURES: u32 = 3;
const BASE_LOCKOUT_SECS: u64 = 5;
const MAX_LOCKOUT_SECS: u64 = 300;
const MAX_THROTTLE_STATE_LEN: usize = 512;

/// Result of one verification attempt. Deliberately carries no
/// code, counter, or secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpVerifyOutcome {
    /// Code matched and the acceptance was persisted first.
    Accepted,
    /// Code did not match (counted toward throttling).
    Rejected,
    /// Code matched an already-accepted counter (counted).
    Replay,
    /// Refused without checking the code; retry after this
    /// many seconds. The code was not consumed.
    LockedOut { retry_after_secs: u64 },
}

fn replay_state_path(state_dir: &Path, entry_id: u64) -> PathBuf {
    state_dir.join(format!("totp-replay-{entry_id}.state"))
}

fn throttle_state_path(state_dir: &Path, entry_id: u64) -> PathBuf {
    state_dir.join(format!("totp-throttle-{entry_id}.state"))
}

/// Build the TOTP account for a vault entry, using its stored
/// parameters (otpauth defaults for legacy secret-only
/// entries). Errors never echo the secret.
fn account_for_entry(entry: &VaultEntry) -> Result<TotpAccount, String> {
    // Id 0 is the unassigned sentinel: every unsaved entry
    // would share the same state files.
    if entry.id == 0 {
        return Err("vault entry has no assigned id; save it before TOTP enrollment".into());
    }
    let mut secret_b32 = entry
        .totp_secret_base32
        .clone()
        .ok_or_else(|| "vault entry has no TOTP secret enrolled".to_string())?;
    let decoded = crate::totp::base32_decode(&secret_b32);
    // Best-effort wipe of the printed-secret copy.
    unsafe {
        for b in secret_b32.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    let secret = decoded.map_err(|e| e.to_string())?;
    // Only an exactly-empty username falls back to the title:
    // a whitespace-only username is a distinct padded identity
    // and TotpAccount refuses it, rather than silently binding
    // to the title identity.
    let account = if entry.username.is_empty() {
        entry.title.as_str()
    } else {
        entry.username.as_str()
    };
    let params = entry
        .effective_totp_params()
        .ok_or_else(|| "vault entry has no TOTP secret enrolled".to_string())?;
    // No trimming: title/username are the binding identity,
    // and a whitespace-padded rename must fail closed as
    // foreign state, not trim back into the enrolled identity.
    TotpAccount::new(
        &entry.title,
        account,
        secret,
        params.algorithm,
        params.digits,
        params.period_secs,
    )
    .map_err(|e| e.to_string())
}

// ------------------------------------------------------------ throttle state

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Throttle {
    consecutive_failures: u32,
    locked_until_unix: Option<u64>,
}

impl Throttle {
    fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.locked_until_unix
            .map(|until| until.saturating_sub(now_unix))
            .unwrap_or(0)
    }

    fn record_failure(&mut self, now_unix: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = lockout_delay(self.consecutive_failures);
        self.locked_until_unix = if delay > 0 {
            Some(now_unix.saturating_add(delay))
        } else {
            None
        };
    }

    fn record_success(&mut self) {
        *self = Throttle::default();
    }
}

fn lockout_delay(failures: u32) -> u64 {
    if failures <= FREE_FAILURES {
        return 0;
    }
    let n = failures - FREE_FAILURES - 1;
    let mut delay = BASE_LOCKOUT_SECS;
    for _ in 0..n.min(30) {
        delay = delay.saturating_mul(2);
        if delay >= MAX_LOCKOUT_SECS {
            return MAX_LOCKOUT_SECS;
        }
    }
    delay.min(MAX_LOCKOUT_SECS)
}

fn encode_throttle(account: &TotpAccount, entry_id: u64, throttle: &Throttle) -> Vec<u8> {
    let locked = match throttle.locked_until_unix {
        Some(until) => until.to_string(),
        None => "none".to_string(),
    };
    let body = format!(
        "CRABBY-TOTP-THROTTLE-v1\nentry={entry_id}\nbinding={}\nfailures={}\nlocked-until={locked}\n",
        hex_encode(&account.binding_digest()),
        throttle.consecutive_failures
    );
    let mac = account.state_mac(b"crabby-totp-throttle-v1\0", body.as_bytes());
    format!("{body}mac={}\n", hex_encode(&mac)).into_bytes()
}

fn decode_throttle(account: &TotpAccount, entry_id: u64, bytes: &[u8]) -> Result<Throttle, String> {
    let corrupt = |what: &str| {
        format!("TOTP throttle state is corrupt or foreign ({what}); refusing to verify")
    };
    let text = std::str::from_utf8(bytes).map_err(|_| corrupt("not UTF-8"))?;
    let mut lines = text.split('\n');
    if lines.next() != Some("CRABBY-TOTP-THROTTLE-v1") {
        return Err(corrupt("bad header"));
    }
    let entry_text = lines
        .next()
        .and_then(|l| l.strip_prefix("entry="))
        .ok_or_else(|| corrupt("missing entry"))?;
    let binding_hex = lines
        .next()
        .and_then(|l| l.strip_prefix("binding="))
        .ok_or_else(|| corrupt("missing binding"))?;
    let failures_text = lines
        .next()
        .and_then(|l| l.strip_prefix("failures="))
        .ok_or_else(|| corrupt("missing failures"))?;
    let locked_text = lines
        .next()
        .and_then(|l| l.strip_prefix("locked-until="))
        .ok_or_else(|| corrupt("missing lockout"))?;
    let mac_hex = lines
        .next()
        .and_then(|l| l.strip_prefix("mac="))
        .ok_or_else(|| corrupt("missing MAC"))?;
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(corrupt("trailing data"));
    }
    if parse_canonical_u64(entry_text) != Some(entry_id) {
        return Err(corrupt("entry mismatch"));
    }
    let binding = hex_decode_32(binding_hex).ok_or_else(|| corrupt("bad binding"))?;
    if !crate::totp::constant_time_eq(&binding, &account.binding_digest()) {
        return Err(corrupt("account binding mismatch"));
    }
    let failures = parse_canonical_u64(failures_text)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| corrupt("bad failures"))?;
    let locked_until_unix = if locked_text == "none" {
        None
    } else {
        Some(parse_canonical_u64(locked_text).ok_or_else(|| corrupt("bad lockout"))?)
    };
    // Consistency: a lockout deadline exists exactly when the
    // failure count is past the free allowance. Anything else
    // was not written by this code, MAC or not.
    if (failures > FREE_FAILURES) != locked_until_unix.is_some() {
        return Err(corrupt("inconsistent lockout"));
    }
    // The writer sets locked-until = now + lockout_delay, so a
    // deadline below the delay itself was never written here.
    if locked_until_unix.is_some_and(|until| until < lockout_delay(failures)) {
        return Err(corrupt("inconsistent lockout deadline"));
    }
    let mac = hex_decode_32(mac_hex).ok_or_else(|| corrupt("bad MAC"))?;
    let body = format!(
        "CRABBY-TOTP-THROTTLE-v1\nentry={entry_text}\nbinding={binding_hex}\nfailures={failures_text}\nlocked-until={locked_text}\n"
    );
    let expected = account.state_mac(b"crabby-totp-throttle-v1\0", body.as_bytes());
    if !crate::totp::constant_time_eq(&mac, &expected) {
        return Err(corrupt("MAC mismatch"));
    }
    Ok(Throttle {
        consecutive_failures: failures,
        locked_until_unix,
    })
}

fn load_throttle(account: &TotpAccount, entry_id: u64, path: &Path) -> Result<Throttle, String> {
    let bytes = crate::read_bounded(path, MAX_THROTTLE_STATE_LEN as u64)?.ok_or_else(|| {
        "TOTP throttle state is missing; refusing to verify without it \
             (enroll the entry first, or re-enroll)"
            .to_string()
    })?;
    decode_throttle(account, entry_id, &bytes)
}

/// Create the throttle file at enrollment, refusing to replace
/// anything already at `path` (same stage + hard-link pattern
/// as replay-state initialization).
fn initialize_throttle(account: &TotpAccount, entry_id: u64, path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Err("TOTP throttle state already exists; refusing to reset it".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat throttle state: {e}")),
    }
    let tmp = crate::stage_private_temp(
        path,
        &encode_throttle(account, entry_id, &Throttle::default()),
    )?;
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    linked.map_err(|e| format!("cannot create throttle state: {e}"))?;
    crate::sync_parent_dir(path)
}

// ------------------------------------------------------------ verify lock

/// Serializes the whole throttle-check + verify + update
/// sequence across processes for one entry. The replay lock
/// inside `verify_persistent` alone would still let two
/// processes both pass the throttle check and race the
/// failure-count update.
struct VerifyLock {
    dir: PathBuf,
}

impl VerifyLock {
    fn acquire(replay_path: &Path) -> Result<Self, String> {
        crate::ensure_parent_dir(replay_path)?;
        let mut lock_os = replay_path.as_os_str().to_os_string();
        lock_os.push(".verify.lock");
        let dir = PathBuf::from(lock_os);
        for _ in 0..100 {
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(format!("cannot lock TOTP verification: {e}")),
            }
        }
        Err(
            "TOTP verification is locked by another verifier (or a stale lock remains); \
             refusing to verify"
                .to_string(),
        )
    }
}

impl Drop for VerifyLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

// ------------------------------------------------------------ entry-level API

/// Enroll a vault entry for TOTP verification: create its
/// replay and throttle state files in `state_dir`. Refuses to
/// overwrite existing state (re-enrollment after state loss or
/// an entry rename is an explicit operator action: remove the
/// old state files first, accepting that replay protection for
/// already-accepted codes resets).
pub fn enroll_entry(state_dir: &Path, entry: &VaultEntry) -> Result<(), String> {
    let account = account_for_entry(entry)?;
    let replay_path = replay_state_path(state_dir, entry.id);
    let throttle_path = throttle_state_path(state_dir, entry.id);
    let _lock = VerifyLock::acquire(&replay_path)?;
    initialize_throttle(&account, entry.id, &throttle_path)?;
    if let Err(e) = account.initialize_replay_state(&replay_path) {
        // Do not leave a half-enrollment behind: the throttle
        // file we just created would block a retry.
        let _ = std::fs::remove_file(&throttle_path);
        return Err(e.to_string());
    }
    Ok(())
}

/// Verify a user-supplied code for a vault entry. See the
/// module docs for the fail-closed and throttling contract.
/// `code` is never logged or included in errors/outcomes.
pub fn verify_entry(
    state_dir: &Path,
    entry: &VaultEntry,
    code: &str,
    now_unix: u64,
) -> Result<TotpVerifyOutcome, String> {
    let mut account = account_for_entry(entry)?;
    let replay_path = replay_state_path(state_dir, entry.id);
    let throttle_path = throttle_state_path(state_dir, entry.id);
    let _lock = VerifyLock::acquire(&replay_path)?;
    let mut throttle = load_throttle(&account, entry.id, &throttle_path)?;
    let remaining = throttle.remaining_secs(now_unix);
    if remaining > 0 {
        // Refused before checking: the code is not consumed,
        // the attempt does not count, and the lockout is not
        // extended (an attacker must not keep a victim locked
        // out forever by spamming attempts).
        return Ok(TotpVerifyOutcome::LockedOut {
            retry_after_secs: remaining,
        });
    }
    // Missing/corrupt replay state is an Err here, before any
    // acceptance can be reported; the counter is persisted
    // MAC-bound inside verify_persistent before Accepted.
    let outcome = account
        .verify_persistent(&replay_path, code, now_unix, VERIFY_WINDOW_STEPS)
        .map_err(|e| e.to_string())?;
    let result = match outcome {
        VerifyOutcome::Accepted { .. } => {
            throttle.record_success();
            TotpVerifyOutcome::Accepted
        }
        VerifyOutcome::Replay { .. } => {
            throttle.record_failure(now_unix);
            TotpVerifyOutcome::Replay
        }
        VerifyOutcome::Rejected => {
            throttle.record_failure(now_unix);
            TotpVerifyOutcome::Rejected
        }
    };
    // Persist the throttle update before reporting the outcome:
    // a crash or write failure must not hand out an acceptance
    // (or a free guess) that left no trace.
    crate::write_atomic_private(
        &throttle_path,
        &encode_throttle(&account, entry.id, &throttle),
    )?;
    Ok(result)
}

// ------------------------------------------------------------ vault-level API

fn unlock_entry(
    state_dir: &Path,
    master_password: &[u8],
    entry_id: u64,
    now_unix: u64,
) -> Result<VaultEntry, String> {
    let vault_path = state_dir.join("vault.crabvault");
    let sealed = vault::load_sealed(&vault_path).map_err(|e| e.to_string())?;
    let unlocked =
        UnlockedVault::unlock(&sealed, master_password, now_unix).map_err(|e| e.to_string())?;
    // Clone the one entry out; the unlocked vault (and every
    // other entry's secrets) is dropped and wiped here.
    unlocked
        .get(entry_id)
        .cloned()
        .ok_or_else(|| format!("no vault entry {entry_id}"))
}

/// `--totp-enroll`: unlock the vault in `state_dir` and enroll
/// `entry_id` for verification. Read-only toward the vault
/// itself (no re-seal, no KDF migration on this path).
pub fn enroll_from_vault(
    state_dir: &Path,
    master_password: &[u8],
    entry_id: u64,
    now_unix: u64,
) -> Result<(), String> {
    let entry = unlock_entry(state_dir, master_password, entry_id, now_unix)?;
    enroll_entry(state_dir, &entry)
}

/// `--totp-verify`: unlock the vault in `state_dir` and verify
/// `code` for `entry_id`.
pub fn verify_from_vault(
    state_dir: &Path,
    master_password: &[u8],
    entry_id: u64,
    code: &str,
    now_unix: u64,
) -> Result<TotpVerifyOutcome, String> {
    let entry = unlock_entry(state_dir, master_password, entry_id, now_unix)?;
    verify_entry(state_dir, &entry, code, now_unix)
}

// ------------------------------------------------------------ small helpers

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totp::TotpAlgorithm;
    use std::sync::atomic::{AtomicU64, Ordering};

    // 20-byte secret; base32 computed through the crate encoder
    // so the fixture cannot drift from the decoder.
    const SECRET: &[u8] = b"12345678901234567890";
    const NOW: u64 = 1_700_000_010; // inside a 30s step

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-verify-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry() -> VaultEntry {
        let mut e = VaultEntry::new_login("Example Bank", "user@example.com", "pw", NOW);
        e.id = 7;
        e.totp_secret_base32 = Some(crate::totp::base32_encode(SECRET));
        e
    }

    fn code_at(unix: u64) -> String {
        crate::totp::totp_at(SECRET, unix, 30, 6, TotpAlgorithm::Sha1).unwrap()
    }

    /// Restore a state file with the private permissions the
    /// production writer uses (`read_bounded` rightly refuses
    /// group/other-writable security state).
    fn restore_private(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn wrong_code(unix: u64) -> String {
        // A code that matches no counter in the ±1 window.
        let valid: Vec<String> = [unix - 30, unix, unix + 30]
            .iter()
            .map(|t| code_at(*t))
            .collect();
        for candidate in ["000000", "111111", "222222", "333333", "444444"] {
            if !valid.iter().any(|v| v == candidate) {
                return candidate.to_string();
            }
        }
        unreachable!()
    }

    #[test]
    fn enroll_then_verify_accepts_once_then_replay() {
        let dir = temp_dir("accept-replay");
        let e = entry();
        enroll_entry(&dir, &e).unwrap();
        let code = code_at(NOW);
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        // Same code again: replay, even in a fresh call (the
        // counter was persisted before Accepted was returned).
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Replay
        );
        // Next step's code still verifies.
        assert_eq!(
            verify_entry(&dir, &e, &code_at(NOW + 30), NOW + 30).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_without_enrollment_fails_closed_and_consumes_nothing() {
        let dir = temp_dir("no-enroll");
        let e = entry();
        let code = code_at(NOW);
        let err = verify_entry(&dir, &e, &code, NOW).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        // The refused attempt must not have created state or
        // consumed the code: enroll, then the same code works.
        enroll_entry(&dir, &e).unwrap();
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_missing_state_fails_closed() {
        let dir = temp_dir("corrupt");
        let e = entry();
        enroll_entry(&dir, &e).unwrap();
        let code = code_at(NOW);

        // Corrupt throttle: refused, code not consumed.
        let throttle_path = throttle_state_path(&dir, e.id);
        let good_throttle = std::fs::read(&throttle_path).unwrap();
        std::fs::write(&throttle_path, b"garbage\n").unwrap();
        assert!(verify_entry(&dir, &e, &code, NOW).is_err());
        restore_private(&throttle_path, &good_throttle);

        // Missing throttle: refused.
        std::fs::remove_file(&throttle_path).unwrap();
        assert!(verify_entry(&dir, &e, &code, NOW).is_err());
        restore_private(&throttle_path, &good_throttle);

        // Corrupt replay state: refused.
        let replay_path = replay_state_path(&dir, e.id);
        let good_replay = std::fs::read(&replay_path).unwrap();
        let mut tampered = good_replay.clone();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        restore_private(&replay_path, &tampered);
        assert!(verify_entry(&dir, &e, &code, NOW).is_err());
        restore_private(&replay_path, &good_replay);

        // Missing replay state: refused, never re-initialized.
        std::fs::remove_file(&replay_path).unwrap();
        assert!(verify_entry(&dir, &e, &code, NOW).is_err());
        assert!(!replay_path.exists());
        restore_private(&replay_path, &good_replay);

        // Everything restored: the original code still verifies,
        // proving none of the refused attempts consumed it.
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_entry_state_fails_closed() {
        let dir = temp_dir("foreign");
        let e = entry();
        enroll_entry(&dir, &e).unwrap();
        let code = code_at(NOW);
        // Same id, different secret: MAC/binding must refuse.
        let mut other_secret = entry();
        other_secret.totp_secret_base32 = Some(crate::totp::base32_encode(b"09876543210987654321"));
        assert!(verify_entry(&dir, &other_secret, &code, NOW).is_err());
        // Renamed entry: binding mismatch, fail closed.
        let mut renamed = entry();
        renamed.title = "Other Bank".into();
        assert!(verify_entry(&dir, &renamed, &code, NOW).is_err());
        // Entry without a TOTP secret: clear error, no state made.
        let mut no_totp = entry();
        no_totp.id = 9;
        no_totp.totp_secret_base32 = None;
        assert!(enroll_entry(&dir, &no_totp).is_err());
        assert!(!replay_state_path(&dir, 9).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enroll_twice_refused_and_state_unchanged() {
        let dir = temp_dir("enroll-twice");
        let e = entry();
        enroll_entry(&dir, &e).unwrap();
        assert!(enroll_entry(&dir, &e).is_err());
        assert_eq!(
            verify_entry(&dir, &e, &code_at(NOW), NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn throttle_locks_out_persists_and_does_not_consume_or_extend() {
        let dir = temp_dir("throttle");
        let e = entry();
        enroll_entry(&dir, &e).unwrap();
        let wrong = wrong_code(NOW);
        // 3 free failures, the 4th locks for 5s.
        for _ in 0..4 {
            assert_eq!(
                verify_entry(&dir, &e, &wrong, NOW).unwrap(),
                TotpVerifyOutcome::Rejected
            );
        }
        // Correct code during lockout: refused, not consumed.
        assert_eq!(
            verify_entry(&dir, &e, &code_at(NOW), NOW + 2).unwrap(),
            TotpVerifyOutcome::LockedOut {
                retry_after_secs: 3
            }
        );
        // Attempts during lockout do not extend it: at NOW+6
        // the (next-step window) code verifies.
        assert_eq!(
            verify_entry(&dir, &e, &code_at(NOW + 30), NOW + 6).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        // Success reset the counter: 3 more failures are free,
        // the 4th locks again (now at the later time base).
        let t = NOW + 60;
        let wrong = wrong_code(t);
        for _ in 0..3 {
            assert_eq!(
                verify_entry(&dir, &e, &wrong, t).unwrap(),
                TotpVerifyOutcome::Rejected
            );
        }
        let account = account_for_entry(&e).unwrap();
        let throttle = load_throttle(&account, e.id, &throttle_state_path(&dir, e.id)).unwrap();
        assert_eq!(throttle.consecutive_failures, 3);
        assert_eq!(throttle.locked_until_unix, None);
        assert_eq!(
            verify_entry(&dir, &e, &wrong, t).unwrap(),
            TotpVerifyOutcome::Rejected
        );
        assert_eq!(
            verify_entry(&dir, &e, &code_at(t), t + 1).unwrap(),
            TotpVerifyOutcome::LockedOut {
                retry_after_secs: 4
            }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lockout_delay_matches_auth_policy_shape() {
        assert_eq!(lockout_delay(0), 0);
        assert_eq!(lockout_delay(3), 0);
        assert_eq!(lockout_delay(4), 5);
        assert_eq!(lockout_delay(5), 10);
        assert_eq!(lockout_delay(6), 20);
        assert_eq!(lockout_delay(20), 300);
        assert_eq!(lockout_delay(u32::MAX), 300);
    }

    #[test]
    fn vault_end_to_end_enroll_and_verify() {
        let dir = temp_dir("vault-e2e");
        let password = b"correct horse battery staple";
        let mut rng = vault::OsRandom;
        let mut unlocked = UnlockedVault::create(password, &mut rng, NOW).unwrap();
        let mut e = entry();
        e.id = 0; // assigned by add()
        let id = unlocked.add(e, NOW).unwrap();
        let sealed = unlocked.seal(&mut rng).unwrap();
        drop(unlocked);
        vault::save_sealed(&dir.join("vault.crabvault"), &sealed).unwrap();

        // Wrong master password: refused before any state exists.
        assert!(enroll_from_vault(&dir, b"wrong password here", id, NOW).is_err());
        assert!(!replay_state_path(&dir, id).exists());
        // Unknown entry id: refused.
        assert!(enroll_from_vault(&dir, password, id + 99, NOW).is_err());

        enroll_from_vault(&dir, password, id, NOW).unwrap();
        let code = code_at(NOW);
        assert_eq!(
            verify_from_vault(&dir, password, id, &code, NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        assert_eq!(
            verify_from_vault(&dir, password, id, &code, NOW).unwrap(),
            TotpVerifyOutcome::Replay
        );
        // Wrong password on verify: error, never an outcome.
        assert!(verify_from_vault(
            &dir,
            b"wrong password here",
            id,
            &code_at(NOW + 30),
            NOW + 30
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_default_params_verify_and_param_change_fails_closed() {
        let dir = temp_dir("params");
        let mut e = entry();
        e.totp_params = Some(crate::vault::TotpParams {
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period_secs: 60,
        });
        enroll_entry(&dir, &e).unwrap();
        let code = crate::totp::totp_at(SECRET, NOW, 60, 8, TotpAlgorithm::Sha256).unwrap();
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Accepted
        );
        assert_eq!(
            verify_entry(&dir, &e, &code, NOW).unwrap(),
            TotpVerifyOutcome::Replay
        );
        // The otpauth-default code for the same secret must not
        // verify against non-default parameters.
        assert_eq!(
            verify_entry(&dir, &e, &code_at(NOW + 60), NOW + 60).unwrap(),
            TotpVerifyOutcome::Rejected
        );
        // Changing parameters after enrollment makes the
        // MAC-bound state foreign: fail closed, never rebind.
        let mut changed = e.clone();
        changed.totp_params = Some(crate::vault::TotpParams::DEFAULT);
        assert!(verify_entry(&dir, &changed, &code_at(NOW + 60), NOW + 60).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_args_parse_and_exclusivity() {
        let parse = |args: &[&str]| crate::parse_args(args.iter().map(|s| s.to_string()));
        let a = parse(&["--totp-verify", "7"]).unwrap();
        assert_eq!(a.totp_verify, Some(7));
        assert_eq!(a.totp_enroll, None);
        let a = parse(&["--totp-enroll=12"]).unwrap();
        assert_eq!(a.totp_enroll, Some(12));
        for bad in [
            vec!["--totp-verify", "0"],
            vec!["--totp-verify", "07"],
            vec!["--totp-verify", "-1"],
            vec!["--totp-verify", "x"],
            vec!["--totp-verify"],
            vec!["--totp-verify", "7", "--totp-verify", "8"],
            vec!["--totp-verify", "7", "--totp-enroll", "7"],
            vec!["--totp-verify", "7", "--once"],
            vec!["--totp-enroll", "7", "--hash", "f"],
            vec!["--totp-verify", "7", "--theme", "dark"],
            vec!["--totp-verify", "7", "--help"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn proof29_unassigned_entry_id_zero_refused() {
        let dir = temp_dir("idzero");
        let mut e = entry();
        e.id = 0;
        assert!(enroll_entry(&dir, &e).is_err());
        assert!(verify_entry(&dir, &e, &code_at(NOW), NOW).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof138_tests {
    use super::*;

    #[test]
    fn proof138_whitespace_only_username_is_not_empty_fallback() {
        // Only an exactly-empty username falls back to the title
        // as account identity. A whitespace-only username is a
        // distinct (padded) identity and must fail closed, not
        // silently bind to the title identity.
        let dir = std::env::temp_dir().join(format!("crabby-proof138-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, user) in [" ", "\t", "\u{a0}", "\u{2003}"].iter().enumerate() {
            let mut e = VaultEntry::new_login("Example Bank", user, "pw", 1_700_000_010);
            e.id = 100 + i as u64;
            e.totp_secret_base32 = Some(crate::totp::base32_encode(b"12345678901234567890"));
            assert!(
                enroll_entry(&dir, &e).is_err(),
                "username {user:?} enrolled"
            );
            assert!(!replay_state_path(&dir, e.id).exists());
        }
        // Exactly-empty username still falls back to the title.
        let mut e = VaultEntry::new_login("Example Bank", "", "pw", 1_700_000_010);
        e.id = 200;
        e.totp_secret_base32 = Some(crate::totp::base32_encode(b"12345678901234567890"));
        enroll_entry(&dir, &e).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof138_throttle_lockout_deadline_consistent_with_delay() {
        // Writer sets locked-until = now + lockout_delay(failures),
        // so a deadline below the delay itself was never written
        // by this code, MAC or not.
        let mut e = VaultEntry::new_login("Example Bank", "user@example.com", "pw", 1_700_000_010);
        e.id = 7;
        e.totp_secret_base32 = Some(crate::totp::base32_encode(b"12345678901234567890"));
        let account = account_for_entry(&e).unwrap();
        for (failures, locked) in [(4, Some(0)), (4, Some(4)), (5, Some(9)), (20, Some(299))] {
            let bytes = encode_throttle(
                &account,
                7,
                &Throttle {
                    consecutive_failures: failures,
                    locked_until_unix: locked,
                },
            );
            assert!(
                decode_throttle(&account, 7, &bytes).is_err(),
                "failures={failures} locked={locked:?} accepted"
            );
        }
        let bytes = encode_throttle(
            &account,
            7,
            &Throttle {
                consecutive_failures: 4,
                locked_until_unix: Some(5),
            },
        );
        assert!(decode_throttle(&account, 7, &bytes).is_ok());
    }
}
