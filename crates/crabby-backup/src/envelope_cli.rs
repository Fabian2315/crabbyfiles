//! Command-line surface for encrypted `.crabenc` exports
//! (Leap-49): the v1 (`src/encryption.rs`) and v2 envelope
//! (`src/envelope.rs`) formats were library-only, so no user
//! could create or open an encrypted export. This module is
//! the whole CLI execution layer; `main.rs` only prints the
//! returned lines and maps errors to exit codes, which keeps
//! every command testable without a process or real
//! environment mutation.
//!
//! Credential custody rules, enforced here and at parse time:
//! - Passwords and recovery keys are never taken from argv
//!   (process lists and shell history would leak them). Each
//!   credential comes from a named environment variable
//!   (`--password-env <VAR>`) or a file
//!   (`--password-file <path>`, one trailing newline stripped).
//! - Credentials are never printed or logged. A generated
//!   recovery key is printed exactly once, in the report of
//!   the command that created it, with its fingerprint.
//! - Outputs refuse to overwrite anything that already
//!   exists, including a symlink.
//! - The agent facade gets only the credential-free
//!   [`envelope_inspect_lines`] read; no credential ever
//!   passes through the facade (same rule as signing seeds).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::envelope::{
    add_or_replace_recovery_slot, combine_recovery_shares, inspect_envelope,
    inspect_recovery_share, open_envelope_file, open_snapshot_envelope, recovery_key_fingerprint,
    remove_recovery_slot, reseal_envelope, rotate_envelope_password, seal_file_envelope,
    seal_snapshot_envelope, split_recovery_key, verify_envelope_credential, Credential,
    EnvelopeInfo, EnvelopeMetadata, PayloadKind, SealReport,
};
use crate::{
    decrypt_backup_file, inspect_encrypted, is_encrypted_file, load_public_key, parse_hex_32, Args,
    BackupError, BundleTrustPolicy, Result,
};

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

/// True when any envelope command flag is present.
pub fn envelope_command_requested(args: &Args) -> bool {
    args.envelope_seal.is_some()
        || args.envelope_seal_snapshot.is_some()
        || args.envelope_open.is_some()
        || args.envelope_open_snapshot.is_some()
        || args.envelope_inspect.is_some()
        || args.envelope_verify.is_some()
        || args.envelope_rotate_password.is_some()
        || args.envelope_recovery_add.is_some()
        || args.envelope_recovery_remove.is_some()
        || args.envelope_reseal.is_some()
        || args.envelope_migrate.is_some()
        || args.recovery_shares_split.is_some()
        || args.recovery_shares_combine.is_some()
        || args.recovery_share_inspect.is_some()
}

/// Read a shares file: one share per line, blank lines and
/// `#` comment lines ignored, bounded size/count. Share text
/// is secret material and is never echoed in errors.
fn read_shares_file(path: &str, what: &str) -> Result<Vec<String>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return invalid(format!("{what}: {path} is not a small regular shares file"));
    }
    let text = fs::read_to_string(path)?;
    let shares: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    if shares.is_empty() {
        return invalid(format!("{what}: {path} holds no shares"));
    }
    if shares.len() > 16 {
        return invalid(format!(
            "{what}: {} shares given; at most 16 exist in one split",
            shares.len()
        ));
    }
    Ok(shares)
}

fn parse_share_shape(text: &str) -> Result<(u8, u8)> {
    let (t, n) = text.split_once("of").ok_or_else(|| {
        BackupError::Invalid(format!(
            "--recovery-shares-split needs <t>of<n>, got {text:?}"
        ))
    })?;
    let parse = |part: &str| -> Result<u8> {
        part.parse::<u8>().map_err(|_| {
            BackupError::Invalid(format!(
                "--recovery-shares-split needs <t>of<n> counts, got {text:?}"
            ))
        })
    };
    Ok((parse(t)?, parse(n)?))
}

/// Resolve one credential from its env-var name or file.
/// `Ok(None)` when neither source was given. The value is
/// never included in any error message.
fn secret(
    env: &dyn Fn(&str) -> Option<String>,
    env_name: &Option<String>,
    file: &Option<String>,
    what: &str,
) -> Result<Option<String>> {
    if let Some(name) = env_name {
        let value = env(name).ok_or_else(|| {
            BackupError::Invalid(format!(
                "{what}: environment variable {name} is not set (credentials are never taken from the command line)"
            ))
        })?;
        if value.is_empty() {
            return invalid(format!("{what}: environment variable {name} is empty"));
        }
        return Ok(Some(value));
    }
    if let Some(path) = file {
        let meta = fs::metadata(path)?;
        if !meta.is_file() || meta.len() > 8192 {
            return invalid(format!(
                "{what}: credential file {path} is not a small regular file"
            ));
        }
        let mut text = fs::read_to_string(path)?;
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        if text.is_empty() {
            return invalid(format!("{what}: credential file {path} is empty"));
        }
        if text.chars().any(|c| c.is_control()) {
            return invalid(format!(
                "{what}: credential file {path} holds control characters; one credential, one line"
            ));
        }
        return Ok(Some(text));
    }
    Ok(None)
}

fn require(value: Option<String>, what: &str, flags: &str) -> Result<String> {
    value.ok_or_else(|| {
        BackupError::Invalid(format!(
            "{what} needs {flags} (credentials are never taken from the command line)"
        ))
    })
}

/// Password xor recovery key for open/verify/reseal-old.
enum OwnedCredential {
    Password(String),
    RecoveryKey(String),
}

impl OwnedCredential {
    fn as_credential(&self) -> Credential<'_> {
        match self {
            OwnedCredential::Password(p) => Credential::Password(p),
            OwnedCredential::RecoveryKey(k) => Credential::RecoveryKey(k),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            OwnedCredential::Password(_) => "password",
            OwnedCredential::RecoveryKey(_) => "recovery key",
        }
    }
}

fn one_credential(
    args: &Args,
    env: &dyn Fn(&str) -> Option<String>,
    what: &str,
) -> Result<OwnedCredential> {
    let password = secret(env, &args.password_env, &args.password_file, what)?;
    let recovery = secret(env, &args.recovery_key_env, &args.recovery_key_file, what)?;
    match (password, recovery) {
        (Some(p), None) => Ok(OwnedCredential::Password(p)),
        (None, Some(k)) => Ok(OwnedCredential::RecoveryKey(k)),
        (Some(_), Some(_)) => invalid(format!(
            "{what}: give a password or a recovery key, not both"
        )),
        (None, None) => invalid(format!(
            "{what} needs --password-env/--password-file or --recovery-key-env/--recovery-key-file"
        )),
    }
}

fn password_only(args: &Args, env: &dyn Fn(&str) -> Option<String>, what: &str) -> Result<String> {
    require(
        secret(env, &args.password_env, &args.password_file, what)?,
        what,
        "--password-env <VAR> or --password-file <path>",
    )
}

fn new_password(args: &Args, env: &dyn Fn(&str) -> Option<String>, what: &str) -> Result<String> {
    require(
        secret(env, &args.new_password_env, &args.new_password_file, what)?,
        what,
        "--new-password-env <VAR> or --new-password-file <path>",
    )
}

fn refuse_existing(dst: &Path, what: &str) -> Result<()> {
    if fs::symlink_metadata(dst).is_ok() {
        return invalid(format!(
            "{what}: {} already exists; refusing to overwrite",
            dst.display()
        ));
    }
    Ok(())
}

fn info_lines(info: &EnvelopeInfo) -> Vec<String> {
    let mut lines = vec![
        format!("format: crabenc v2 envelope (key id {})", info.key_id),
        format!(
            "payload: {} ({} plaintext bytes, sha256 {})",
            match info.metadata.payload_kind {
                PayloadKind::File => "file",
                PayloadKind::SnapshotBundle => "snapshot bundle",
            },
            info.plaintext_len,
            info.plaintext_sha256
        ),
        format!(
            "password slot: PBKDF2-HMAC-SHA256 x{}; recovery slot: {}",
            info.password_iterations,
            if info.has_recovery_slot {
                "present"
            } else {
                "absent"
            }
        ),
        format!("created: {} (unix)", info.created_unix),
    ];
    if let Some(label) = &info.metadata.label {
        lines.push(format!("label: {label}"));
    }
    if let (Some(snapshot), Some(job)) = (&info.metadata.snapshot_id, &info.metadata.job_id) {
        lines.push(format!("snapshot: {snapshot} (job {job})"));
    }
    if let Some(digest) = &info.metadata.manifest_sha256 {
        lines.push(format!("manifest sha256: {digest}"));
    }
    lines.push("metadata is authenticated on open but readable without a credential".to_string());
    lines
}

fn seal_lines(dst: &Path, report: &SealReport) -> Vec<String> {
    let mut lines = vec![format!("sealed {}", dst.display())];
    lines.extend(info_lines(&report.info));
    if let Some(key) = &report.recovery_key {
        lines.push(format!(
            "recovery key (shown once, never stored; write it down now): {key}"
        ));
        if let Ok(fingerprint) = recovery_key_fingerprint(key) {
            lines.push(format!("recovery key fingerprint: {fingerprint}"));
        }
    }
    lines
}

/// Credential-free header report for a `.crabenc` file, v2
/// envelope or v1. This is also the agent facade read: it
/// proves nothing about any credential and decrypts nothing.
pub fn envelope_inspect_lines(path: &Path) -> Result<Vec<String>> {
    if let Ok(info) = inspect_envelope(path) {
        let mut lines = vec![format!("{}: encrypted export", path.display())];
        lines.extend(info_lines(&info));
        return Ok(lines);
    }
    if is_encrypted_file(path) {
        let header = inspect_encrypted(path)?;
        return Ok(vec![
            format!("{}: encrypted export", path.display()),
            "format: crabenc v1 (password only, no recovery key, no rotation)".to_string(),
            header.describe(),
            "migrate with --envelope-migrate to gain a recovery slot and password rotation"
                .to_string(),
        ]);
    }
    invalid(format!(
        "{} is not a Crabby encrypted export (neither v2 envelope nor v1 .crabenc)",
        path.display()
    ))
}

fn unique_sibling(dir: &Path, stem: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for i in 0..1000u32 {
        let candidate = dir.join(format!(".{stem}-{}-{nanos}-{i}", std::process::id()));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    dir.join(format!(".{stem}-{}-{nanos}-fallback", std::process::id()))
}

fn parent_of(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Best-effort zero-overwrite then remove (plaintext temps).
fn scrub_remove(path: &Path) {
    use std::io::Write;
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            let zeros = [0u8; 64 * 1024];
            let mut left = meta.len();
            while left > 0 {
                let n = left.min(zeros.len() as u64) as usize;
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                left -= n as u64;
            }
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn trust_policy(args: &Args) -> Result<BundleTrustPolicy> {
    let mut trusted = Vec::new();
    for hexkey in &args.trusted_keys {
        trusted.push(parse_hex_32(hexkey, "trusted key")?);
    }
    for key_path in &args.trusted_key_files {
        trusted.push(load_public_key(Path::new(key_path))?);
    }
    Ok(BundleTrustPolicy {
        trusted_keys: trusted,
        require_signed: args.require_signed,
        require_trusted: args.require_trusted,
    })
}

/// Execute the one envelope command in `args` (parse-time
/// validation guarantees at most one, with its companion
/// flags). Returns report lines; generated recovery keys
/// appear exactly once in those lines and nowhere else.
pub fn run_envelope_cli(args: &Args, env: &dyn Fn(&str) -> Option<String>) -> Result<Vec<String>> {
    if let Some(shape) = &args.recovery_shares_split {
        let (threshold, count) = parse_share_shape(shape)?;
        let key = require(
            secret(
                env,
                &args.recovery_key_env,
                &args.recovery_key_file,
                "--recovery-shares-split",
            )?,
            "--recovery-shares-split",
            "--recovery-key-env <VAR> or --recovery-key-file <path>",
        )?;
        let fingerprint = recovery_key_fingerprint(&key)?;
        let shares = split_recovery_key(&key, threshold, count)?;
        let mut lines = vec![
            format!(
                "split recovery key (fingerprint {fingerprint}) into {count} shares; any {threshold} reconstruct it, fewer reveal nothing"
            ),
            "shares print exactly once and are never stored; give each share to a different holder and never keep them together:".to_string(),
        ];
        for (i, share) in shares.iter().enumerate() {
            lines.push(format!("share {} of {count}: {share}", i + 1));
        }
        lines.push(
            "reconstruct with --recovery-shares-combine <shares-file> (one share per line)"
                .to_string(),
        );
        return Ok(lines);
    }
    if let Some(path) = &args.recovery_shares_combine {
        let shares = read_shares_file(path, "--recovery-shares-combine")?;
        let key = combine_recovery_shares(&shares)?;
        let fingerprint = recovery_key_fingerprint(&key)?;
        return Ok(vec![
            format!(
                "reconstructed recovery key from {} share(s); confirm the fingerprint matches your recovery kit before use",
                shares.len()
            ),
            format!("recovery key (prints exactly once, never stored): {key}"),
            format!("fingerprint: {fingerprint}"),
        ]);
    }
    if let Some(path) = &args.recovery_share_inspect {
        let shares = read_shares_file(path, "--recovery-share-inspect")?;
        let mut lines = Vec::new();
        for share in &shares {
            let info = inspect_recovery_share(share)?;
            lines.push(format!(
                "share {} of {} (threshold {}, split {}, {}-byte secret): checksum ok",
                info.index, info.count, info.threshold, info.split_id_hex, info.secret_bytes
            ));
        }
        lines.push("inspect prints no secret material".to_string());
        return Ok(lines);
    }
    if let Some(path) = &args.envelope_inspect {
        return envelope_inspect_lines(Path::new(path));
    }
    if let Some(src) = &args.envelope_seal {
        let dst = PathBuf::from(args.envelope_out.as_deref().unwrap_or_default());
        refuse_existing(&dst, "--envelope-seal")?;
        let password = password_only(args, env, "--envelope-seal")?;
        let report = seal_file_envelope(
            Path::new(src),
            &dst,
            &password,
            &EnvelopeMetadata::file(args.envelope_label.clone()),
            args.envelope_recovery,
        )?;
        return Ok(seal_lines(&dst, &report));
    }
    if let Some(snapshot_dir) = &args.envelope_seal_snapshot {
        let dst = PathBuf::from(args.envelope_out.as_deref().unwrap_or_default());
        refuse_existing(&dst, "--envelope-seal-snapshot")?;
        let password = password_only(args, env, "--envelope-seal-snapshot")?;
        let report = seal_snapshot_envelope(
            Path::new(snapshot_dir),
            &dst,
            &password,
            args.envelope_label.clone(),
            args.envelope_recovery,
        )?;
        let mut lines = vec![format!("snapshot bundle: {}", report.bundle.summary())];
        lines.extend(seal_lines(&dst, &report.seal));
        return Ok(lines);
    }
    if let Some(src) = &args.envelope_open {
        let src = Path::new(src);
        let dst = PathBuf::from(args.envelope_out.as_deref().unwrap_or_default());
        refuse_existing(&dst, "--envelope-open")?;
        let credential = one_credential(args, env, "--envelope-open")?;
        if inspect_envelope(src).is_ok() {
            let info = open_envelope_file(src, &dst, credential.as_credential())?;
            let mut lines = vec![format!(
                "opened {} -> {} with {} ({} plaintext bytes, digest verified)",
                src.display(),
                dst.display(),
                credential.kind(),
                info.plaintext_len
            )];
            lines.extend(info_lines(&info));
            return Ok(lines);
        }
        if is_encrypted_file(src) {
            let OwnedCredential::Password(password) = &credential else {
                return invalid(
                    "--envelope-open: v1 .crabenc is password-only; a recovery key cannot open it (migrate with --envelope-migrate)",
                );
            };
            let bytes = decrypt_backup_file(src, &dst, password)?;
            return Ok(vec![format!(
                "opened {} -> {} with password ({bytes} plaintext bytes; v1 format, consider --envelope-migrate)",
                src.display(),
                dst.display()
            )]);
        }
        return invalid(format!(
            "{} is not a Crabby encrypted export (neither v2 envelope nor v1 .crabenc)",
            src.display()
        ));
    }
    if let Some(src) = &args.envelope_open_snapshot {
        let destination = PathBuf::from(args.destination.as_deref().unwrap_or_default());
        let credential = one_credential(args, env, "--envelope-open-snapshot")?;
        let policy = trust_policy(args)?;
        let report = open_snapshot_envelope(
            Path::new(src),
            &destination,
            credential.as_credential(),
            &policy,
        )?;
        return Ok(vec![
            format!(
                "opened sealed snapshot {} with {} into {}",
                src,
                credential.kind(),
                destination.display()
            ),
            format!("bundle: {}", report.bundle.summary()),
            format!(
                "imported snapshot {} ({} new chunk(s), {} reused, {} legacy file(s), {})",
                report.import.snapshot_id,
                report.import.new_chunks,
                report.import.reused_chunks,
                report.import.legacy_files,
                report.import.signature.label()
            ),
            "authenticated envelope metadata matched the bundle manifest before import".to_string(),
        ]);
    }
    if let Some(path) = &args.envelope_verify {
        let path = Path::new(path);
        let credential = one_credential(args, env, "--envelope-verify")?;
        if inspect_envelope(path).is_ok() {
            let info = verify_envelope_credential(path, credential.as_credential())?;
            let mut lines = vec![format!(
                "{}: {} verified (payload not decrypted)",
                path.display(),
                credential.kind()
            )];
            lines.extend(info_lines(&info));
            return Ok(lines);
        }
        if is_encrypted_file(path) {
            let OwnedCredential::Password(password) = &credential else {
                return invalid(
                    "--envelope-verify: v1 .crabenc is password-only; a recovery key cannot verify it",
                );
            };
            // v1 has no header-only credential check: decrypt
            // to a scrubbed temp so authentication is real.
            let tmp = unique_sibling(&parent_of(path), "crabby-env-verify");
            let result = decrypt_backup_file(path, &tmp, password);
            scrub_remove(&tmp);
            let bytes = result?;
            return Ok(vec![format!(
                "{}: password verified by full v1 decryption ({bytes} bytes, plaintext temp scrubbed; consider --envelope-migrate)",
                path.display()
            )]);
        }
        return invalid(format!(
            "{} is not a Crabby encrypted export (neither v2 envelope nor v1 .crabenc)",
            path.display()
        ));
    }
    if let Some(path) = &args.envelope_rotate_password {
        let old = password_only(args, env, "--envelope-rotate-password")?;
        let new = new_password(args, env, "--envelope-rotate-password")?;
        if old == new {
            return invalid("--envelope-rotate-password: new password equals the old one");
        }
        let info = rotate_envelope_password(Path::new(path), &old, &new)?;
        let mut lines = vec![format!(
            "{path}: password rotated (header re-wrap only; payload, key id and recovery slot untouched; old password no longer works)"
        )];
        lines.extend(info_lines(&info));
        return Ok(lines);
    }
    if let Some(path) = &args.envelope_recovery_add {
        let password = password_only(args, env, "--envelope-recovery-add")?;
        let (info, key) = add_or_replace_recovery_slot(Path::new(path), &password)?;
        let mut lines = vec![format!(
            "{path}: recovery slot {} (any previous recovery key no longer works)",
            if info.has_recovery_slot {
                "written"
            } else {
                "missing"
            }
        )];
        lines.extend(info_lines(&info));
        lines.push(format!(
            "recovery key (shown once, never stored; write it down now): {key}"
        ));
        if let Ok(fingerprint) = recovery_key_fingerprint(&key) {
            lines.push(format!("recovery key fingerprint: {fingerprint}"));
        }
        return Ok(lines);
    }
    if let Some(path) = &args.envelope_recovery_remove {
        let password = password_only(args, env, "--envelope-recovery-remove")?;
        let info = remove_recovery_slot(Path::new(path), &password)?;
        let mut lines = vec![format!(
            "{path}: recovery slot removed (the recovery key no longer works; password unaffected)"
        )];
        lines.extend(info_lines(&info));
        return Ok(lines);
    }
    if let Some(path) = &args.envelope_reseal {
        let new = new_password(args, env, "--envelope-reseal")?;
        let keep = if args.envelope_keep_recovery {
            Some(require(
                secret(
                    env,
                    &args.recovery_key_env,
                    &args.recovery_key_file,
                    "--envelope-reseal --envelope-keep-recovery",
                )?,
                "--envelope-reseal --envelope-keep-recovery",
                "--recovery-key-env <VAR> or --recovery-key-file <path>",
            )?)
        } else {
            None
        };
        // Old credential: password, or the recovery key when
        // no password source was given. With --keep-recovery
        // the recovery source is the kept key, so the old
        // credential must then be the password.
        let old = if keep.is_some() {
            OwnedCredential::Password(password_only(args, env, "--envelope-reseal")?)
        } else {
            one_credential(args, env, "--envelope-reseal")?
        };
        let report = reseal_envelope(
            Path::new(path),
            old.as_credential(),
            &new,
            keep.as_deref(),
            args.envelope_recovery,
        )?;
        let mut lines = vec![format!(
            "{path}: resealed under a fresh data key with {} (old credentials no longer work{})",
            old.kind(),
            if keep.is_some() {
                ", kept recovery key still works"
            } else {
                ""
            }
        )];
        lines.extend(info_lines(&report.info));
        if let Some(key) = &report.recovery_key {
            lines.push(format!(
                "recovery key (shown once, never stored; write it down now): {key}"
            ));
            if let Ok(fingerprint) = recovery_key_fingerprint(key) {
                lines.push(format!("recovery key fingerprint: {fingerprint}"));
            }
        }
        return Ok(lines);
    }
    if let Some(path) = &args.envelope_migrate {
        let src = Path::new(path);
        if inspect_envelope(src).is_ok() {
            return invalid(format!(
                "{path} is already a v2 envelope; use --envelope-rotate-password or --envelope-reseal"
            ));
        }
        if !is_encrypted_file(src) {
            return invalid(format!(
                "{path} is not a v1 .crabenc export; nothing to migrate"
            ));
        }
        let old = password_only(args, env, "--envelope-migrate")?;
        let new = match secret(
            env,
            &args.new_password_env,
            &args.new_password_file,
            "--envelope-migrate",
        )? {
            Some(new) => new,
            None => old.clone(),
        };
        let dst = match &args.envelope_out {
            Some(out) => {
                let dst = PathBuf::from(out);
                refuse_existing(&dst, "--envelope-migrate")?;
                dst
            }
            None => src.to_path_buf(),
        };
        let in_place = dst == src;
        let dir = parent_of(&dst);
        let plain_tmp = unique_sibling(&dir, "crabby-env-migrate-plain");
        let sealed_tmp = unique_sibling(&dir, "crabby-env-migrate-sealed");
        let result = (|| -> Result<SealReport> {
            decrypt_backup_file(src, &plain_tmp, &old)?;
            seal_file_envelope(
                &plain_tmp,
                &sealed_tmp,
                &new,
                &EnvelopeMetadata::file(args.envelope_label.clone()),
                args.envelope_recovery,
            )
        })();
        scrub_remove(&plain_tmp);
        let report = match result {
            Ok(report) => report,
            Err(e) => {
                let _ = fs::remove_file(&sealed_tmp);
                return Err(e);
            }
        };
        // Land only after the v2 envelope is fully written;
        // in-place replaces the v1 file at the last step.
        fs::rename(&sealed_tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&sealed_tmp);
            BackupError::from(e)
        })?;
        let mut lines = vec![format!(
            "migrated {path} from v1 to v2 envelope{} ({})",
            if in_place { " in place" } else { "" },
            if new == old {
                "password unchanged"
            } else {
                "new password set"
            }
        )];
        if !in_place {
            lines.push(format!("v2 envelope: {}", dst.display()));
            lines.push(format!("v1 original left untouched at {path}"));
        }
        lines.extend(info_lines(&report.info));
        if let Some(key) = &report.recovery_key {
            lines.push(format!(
                "recovery key (shown once, never stored; write it down now): {key}"
            ));
            if let Ok(fingerprint) = recovery_key_fingerprint(key) {
                lines.push(format!("recovery key fingerprint: {fingerprint}"));
            }
        }
        return Ok(lines);
    }
    invalid("no envelope command given")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_args;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crabby-backup-envcli-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| {
            owned
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    fn run(argv: &[&str], env: &dyn Fn(&str) -> Option<String>) -> Result<Vec<String>> {
        let args = parse_args(argv.iter().map(|s| s.to_string()))?;
        run_envelope_cli(&args, env)
    }

    #[test]
    fn seal_open_verify_rotate_recovery_reseal_round_trip() {
        let d = dir("roundtrip");
        let plain = d.join("notes.txt");
        fs::write(&plain, b"hello envelope").unwrap();
        let sealed = d.join("notes.txt.crabenc");
        let env = env_of(&[
            ("PW", "correct horse battery"),
            ("NEW", "a fresher password"),
        ]);
        let lines = run(
            &[
                "--envelope-seal",
                plain.to_str().unwrap(),
                "--envelope-out",
                sealed.to_str().unwrap(),
                "--envelope-label",
                "notes",
                "--envelope-recovery",
                "--password-env",
                "PW",
            ],
            &env,
        )
        .unwrap();
        let recovery = lines
            .iter()
            .find_map(|l| l.split("now): ").nth(1))
            .expect("recovery key printed once")
            .to_string();
        assert!(lines.iter().any(|l| l.contains("recovery slot: present")));
        // Refuse overwrite, refuse missing credential source.
        assert!(run(
            &[
                "--envelope-seal",
                plain.to_str().unwrap(),
                "--envelope-out",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &env,
        )
        .is_err());
        let noenv = env_of(&[]);
        assert!(run(
            &[
                "--envelope-open",
                sealed.to_str().unwrap(),
                "--envelope-out",
                d.join("x").to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &noenv,
        )
        .unwrap_err()
        .to_string()
        .contains("not set"));
        // Inspect needs no credential and names the metadata.
        let lines = run(&["--envelope-inspect", sealed.to_str().unwrap()], &noenv).unwrap();
        assert!(lines.iter().any(|l| l.contains("label: notes")));
        // Verify + open with the recovery key.
        let renv = env_of(&[("RK", recovery.as_str())]);
        let lines = run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &renv,
        )
        .unwrap();
        assert!(lines[0].contains("recovery key verified"));
        let opened = d.join("opened.txt");
        run(
            &[
                "--envelope-open",
                sealed.to_str().unwrap(),
                "--envelope-out",
                opened.to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &renv,
        )
        .unwrap();
        assert_eq!(fs::read(&opened).unwrap(), b"hello envelope");
        // Wrong password fails and leaves no output.
        let wrong = env_of(&[("PW", "wrong wrong wrong")]);
        let bad_out = d.join("bad.txt");
        assert!(run(
            &[
                "--envelope-open",
                sealed.to_str().unwrap(),
                "--envelope-out",
                bad_out.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &wrong,
        )
        .is_err());
        assert!(!bad_out.exists());
        // Rotate: old stops, new works, recovery slot survives.
        run(
            &[
                "--envelope-rotate-password",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
                "--new-password-env",
                "NEW",
            ],
            &env,
        )
        .unwrap();
        assert!(run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &env,
        )
        .is_err());
        run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &renv,
        )
        .unwrap();
        // Remove recovery, then it stops working.
        let newenv = env_of(&[("PW", "a fresher password")]);
        run(
            &[
                "--envelope-recovery-remove",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &newenv,
        )
        .unwrap();
        assert!(run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &renv,
        )
        .is_err());
        // Add a fresh recovery slot, reseal keeping it.
        let lines = run(
            &[
                "--envelope-recovery-add",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &newenv,
        )
        .unwrap();
        let recovery2 = lines
            .iter()
            .find_map(|l| l.split("now): ").nth(1))
            .unwrap()
            .to_string();
        let reseal_env = env_of(&[
            ("PW", "a fresher password"),
            ("NEW", "third password here"),
            ("RK", recovery2.as_str()),
        ]);
        run(
            &[
                "--envelope-reseal",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
                "--new-password-env",
                "NEW",
                "--envelope-keep-recovery",
                "--recovery-key-env",
                "RK",
            ],
            &reseal_env,
        )
        .unwrap();
        run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &reseal_env,
        )
        .unwrap();
        assert!(run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &reseal_env,
        )
        .is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn v1_open_verify_and_migrate() {
        let d = dir("v1");
        let plain = d.join("old.txt");
        fs::write(&plain, b"legacy bytes").unwrap();
        let v1 = d.join("old.txt.crabenc");
        crate::encrypt_backup_file(&plain, &v1, "legacy password").unwrap();
        let env = env_of(&[("PW", "legacy password"), ("NEW", "migrated password")]);
        let lines = run(&["--envelope-inspect", v1.to_str().unwrap()], &env).unwrap();
        assert!(lines.iter().any(|l| l.contains("crabenc v1")));
        let lines = run(
            &[
                "--envelope-verify",
                v1.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &env,
        )
        .unwrap();
        assert!(lines[0].contains("full v1 decryption"));
        // Recovery key cannot open v1.
        let renv = env_of(&[("RK", "whatever")]);
        assert!(run(
            &[
                "--envelope-open",
                v1.to_str().unwrap(),
                "--envelope-out",
                d.join("o").to_str().unwrap(),
                "--recovery-key-env",
                "RK",
            ],
            &renv,
        )
        .is_err());
        // Migrate in place with a new password + recovery.
        let lines = run(
            &[
                "--envelope-migrate",
                v1.to_str().unwrap(),
                "--password-env",
                "PW",
                "--new-password-env",
                "NEW",
                "--envelope-recovery",
            ],
            &env,
        )
        .unwrap();
        assert!(lines[0].contains("migrated"));
        assert!(inspect_envelope(&v1).is_ok());
        // Migrating again refuses: already v2.
        assert!(run(
            &[
                "--envelope-migrate",
                v1.to_str().unwrap(),
                "--password-env",
                "NEW",
            ],
            &env,
        )
        .is_err());
        let opened = d.join("opened.txt");
        run(
            &[
                "--envelope-open",
                v1.to_str().unwrap(),
                "--envelope-out",
                opened.to_str().unwrap(),
                "--password-env",
                "NEW",
            ],
            &env,
        )
        .unwrap();
        assert_eq!(fs::read(&opened).unwrap(), b"legacy bytes");
        // Wrong migrate password leaves the v1 file untouched.
        let v1b = d.join("b.crabenc");
        crate::encrypt_backup_file(&plain, &v1b, "legacy password").unwrap();
        let before = fs::read(&v1b).unwrap();
        let wrong = env_of(&[("PW", "not the password")]);
        assert!(run(
            &[
                "--envelope-migrate",
                v1b.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &wrong,
        )
        .is_err());
        assert_eq!(fs::read(&v1b).unwrap(), before);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn seal_and_open_snapshot_round_trip() {
        let d = dir("snapshot");
        let src = d.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let job = crate::BackupJob::new("Docs", vec![src], d.join("dest"));
        let report = crate::run_backup(&job, 1_700_000_000).unwrap();
        let sealed = d.join("snap.crabenc");
        let env = env_of(&[("PW", "snapshot password")]);
        let lines = run(
            &[
                "--envelope-seal-snapshot",
                report.snapshot_dir.to_str().unwrap(),
                "--envelope-out",
                sealed.to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &env,
        )
        .unwrap();
        assert!(
            lines.iter().any(|l| l.contains("snapshot bundle")),
            "{lines:?}"
        );
        let lines = run(&["--envelope-inspect", sealed.to_str().unwrap()], &env).unwrap();
        assert!(
            lines.iter().any(|l| l.contains("manifest sha256")),
            "{lines:?}"
        );
        // Require-signed refuses the unsigned bundle inside.
        assert!(run(
            &[
                "--envelope-open-snapshot",
                sealed.to_str().unwrap(),
                "--destination",
                d.join("imported").to_str().unwrap(),
                "--password-env",
                "PW",
                "--require-signed",
            ],
            &env,
        )
        .is_err());
        let lines = run(
            &[
                "--envelope-open-snapshot",
                sealed.to_str().unwrap(),
                "--destination",
                d.join("imported").to_str().unwrap(),
                "--password-env",
                "PW",
            ],
            &env,
        )
        .unwrap();
        assert!(
            lines.iter().any(|l| l.contains("imported snapshot")),
            "{lines:?}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn credential_files_and_secret_hygiene() {
        let d = dir("files");
        let plain = d.join("a.txt");
        fs::write(&plain, b"data").unwrap();
        let pw_file = d.join("pw.txt");
        fs::write(&pw_file, "file password\n").unwrap();
        let sealed = d.join("a.crabenc");
        let noenv = env_of(&[]);
        run(
            &[
                "--envelope-seal",
                plain.to_str().unwrap(),
                "--envelope-out",
                sealed.to_str().unwrap(),
                "--password-file",
                pw_file.to_str().unwrap(),
            ],
            &noenv,
        )
        .unwrap();
        // Multi-line credential file refuses without echoing it.
        fs::write(&pw_file, "line one\nline two\n").unwrap();
        let err = run(
            &[
                "--envelope-verify",
                sealed.to_str().unwrap(),
                "--password-file",
                pw_file.to_str().unwrap(),
            ],
            &noenv,
        )
        .unwrap_err()
        .to_string();
        assert!(!err.contains("line one"), "{err}");
        // Not-an-export inspect names both formats.
        let err = run(&["--envelope-inspect", plain.to_str().unwrap()], &noenv)
            .unwrap_err()
            .to_string();
        assert!(err.contains("neither v2 envelope nor v1"), "{err}");
        let _ = fs::remove_dir_all(&d);
    }
}
