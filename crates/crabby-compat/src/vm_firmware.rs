//! UEFI firmware (OVMF pflash) surface for a registered VM:
//! metadata-only probing of the code/vars images, a read-only
//! firmware plan/status render, and the two guarded writes that
//! manage the per-VM vars image — `init-vars` (create it from a
//! template, never overwriting anything) and `reset-vars`
//! (replace it from a template via a sibling temp + rename).
//!
//! Honesty rules (same as the rest of Crabby):
//! - Probing is `symlink_metadata` only: it never follows a
//!   symlink and never opens firmware contents, so a planted
//!   symlink is reported as refused, not silently resolved.
//! - The code image is planned read-only and is never written
//!   here. The vars image is per-VM writable state (boot
//!   entries, Secure Boot keys): never share one vars file
//!   between VMs, and never point vars at the shared template.
//! - Secure Boot planning (SMM + the pflash `secure` property)
//!   cannot verify that the OVMF build supports it or that keys
//!   are enrolled in the vars image; renders say so instead of
//!   claiming a verified Secure Boot chain.
//! - `init-vars`/`reset-vars` validate everything in dry-run
//!   mode and write nothing; execute mode re-validates, reads
//!   the template bounded (regular non-symlink file, at most
//!   [`MAX_VARS_TEMPLATE_BYTES`]), and creates files `O_EXCL`
//!   at mode 0600 on Unix. Firmware contents are never logged.

use crate::textfmt::esc_display;
use crate::vm::{FirmwareSpec, SeamlessVmSpec};
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Largest vars template `init-vars`/`reset-vars` will copy.
/// Real OVMF vars images are a few MiB (4 MiB for the common
/// `OVMF_VARS_4M.fd`); 64 MiB leaves generous headroom while
/// keeping the bounded read honest.
pub const MAX_VARS_TEMPLATE_BYTES: u64 = 64 * 1024 * 1024;

/// State of one firmware file (code or vars) from metadata
/// alone. `Refused` carries the reason a present path is not
/// usable (symlink, non-regular, zero-size, unstatable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirmwareFileState {
    Ready { size: u64 },
    Missing,
    Refused(String),
}

impl FirmwareFileState {
    pub fn is_ready(&self) -> bool {
        matches!(self, FirmwareFileState::Ready { .. })
    }

    pub fn label(&self) -> String {
        match self {
            FirmwareFileState::Ready { size } => format!("ready ({size} bytes)"),
            FirmwareFileState::Missing => "missing".to_string(),
            FirmwareFileState::Refused(reason) => format!("refused: {}", esc_display(reason)),
        }
    }
}

/// Probed state of both pflash images plus the spec's Secure
/// Boot flag (a planning input, not a verified property).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareStatus {
    pub code: FirmwareFileState,
    pub vars: FirmwareFileState,
    pub secure_boot: bool,
}

impl FirmwareStatus {
    pub fn all_ready(&self) -> bool {
        self.code.is_ready() && self.vars.is_ready()
    }
}

/// The firmware spec of a registered VM, or an honest remedy:
/// firmware commands need the VM re-registered with explicit
/// code/vars paths rather than guessing OVMF locations.
pub fn firmware_from_spec(spec: &SeamlessVmSpec) -> Result<&FirmwareSpec, String> {
    spec.firmware.as_ref().ok_or_else(|| {
        format!(
            "VM '{}' has no UEFI firmware registered; re-register it with \
             --firmware-code PATH --firmware-vars PATH (add --secure-boot \
             if wanted) before running firmware commands",
            spec.name
        )
    })
}

/// Metadata-only probe of one firmware path. Never follows a
/// symlink and never opens the file: absent is `Missing`, a
/// symlink / non-regular / zero-size path is `Refused`.
fn probe_file(path: &Path) -> FirmwareFileState {
    match std::fs::symlink_metadata(path) {
        Ok(stat) => {
            if stat.file_type().is_symlink() {
                FirmwareFileState::Refused(
                    "is a symlink; refusing to follow it — point the spec at \
                     the real file"
                        .to_string(),
                )
            } else if !stat.is_file() {
                FirmwareFileState::Refused("not a regular file".to_string())
            } else if stat.len() == 0 {
                FirmwareFileState::Refused("zero-size (empty) file".to_string())
            } else {
                FirmwareFileState::Ready { size: stat.len() }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FirmwareFileState::Missing,
        Err(e) => FirmwareFileState::Refused(format!("cannot stat {}: {e}", path.display())),
    }
}

/// Probe both firmware images of a spec. Read-only; contents
/// are never opened.
pub fn probe_firmware(fw: &FirmwareSpec) -> FirmwareStatus {
    let code = probe_file(&fw.code_path);
    // Code and vars aliasing one file (same spelling, `sub/../`,
    // symlinked parent, or hardlink) is never ready: QEMU would
    // open the read-only code pflash as writable per-VM state.
    // The init/reset guard refuses this; the probe must not
    // report ready for a spec that guard would reject.
    let vars_probe = probe_file(&fw.vars_path);
    // Only override a vars verdict that would otherwise stand:
    // when code is a symlink onto vars, code already refuses
    // and vars itself is a sound file.
    let vars = if paths_alias(&fw.vars_path, &fw.code_path)
        && !matches!(code, FirmwareFileState::Refused(_))
        && !matches!(vars_probe, FirmwareFileState::Refused(_))
    {
        FirmwareFileState::Refused(
            "same file as the firmware code image; vars must be a              different, per-VM writable file"
                .to_string(),
        )
    } else {
        vars_probe
    };
    FirmwareStatus {
        code,
        vars,
        secure_boot: fw.secure_boot,
    }
}

fn secure_boot_line(secure_boot: bool) -> String {
    if secure_boot {
        "secure boot: enabled — plan adds SMM (smm=on) and the cfi.pflash01 \
         secure property; requires a Secure-Boot-capable OVMF build and keys \
         enrolled in the vars image, which this cannot verify (keys not \
         verified)"
            .to_string()
    } else {
        "secure boot: disabled — no SMM or pflash secure property planned".to_string()
    }
}

/// Read-only firmware plan for a VM: what QEMU would be handed,
/// what is missing/refused, and the remedy for missing vars.
/// Writes nothing.
pub fn render_firmware_plan(name: &str, fw: &FirmwareSpec, status: &FirmwareStatus) -> String {
    let name = esc_display(name);
    let mut out = format!(
        "VM '{name}' firmware plan (read-only; nothing written):\n  \
         code pflash (unit 0, read-only, never written): {} — {}\n  \
         vars pflash (unit 1, per-VM writable): {} — {}\n  {}\n  \
         warning: never share one vars file between VMs; each VM needs its \
         own private copy of the vars template, or boot entries and Secure \
         Boot keys corrupt each other",
        esc_display(&fw.code_path.to_string_lossy()),
        status.code.label(),
        esc_display(&fw.vars_path.to_string_lossy()),
        status.vars.label(),
        secure_boot_line(status.secure_boot),
    );
    if matches!(status.code, FirmwareFileState::Missing) {
        out.push_str(
            "\n  remedy: firmware code is missing; install OVMF (edk2-ovmf) \
             or re-register the VM with --firmware-code pointing at the \
             installed code image",
        );
    }
    if matches!(status.vars, FirmwareFileState::Missing) {
        out.push_str(&format!(
            "\n  remedy: vars image is missing; run init-vars with the OVMF \
             vars template to create {} (a fresh private copy — never copy \
             or share another VM's vars file)",
            esc_display(&fw.vars_path.to_string_lossy())
        ));
    }
    out
}

/// One-screen firmware status for a VM. Read-only.
pub fn render_firmware_status(name: &str, fw: &FirmwareSpec, status: &FirmwareStatus) -> String {
    let name = esc_display(name);
    format!(
        "VM '{name}' firmware status:\n  \
         code (read-only): {} — {}\n  \
         vars (per-VM writable): {} — {}\n  {}\n  \
         firmware: {}",
        esc_display(&fw.code_path.to_string_lossy()),
        status.code.label(),
        esc_display(&fw.vars_path.to_string_lossy()),
        status.vars.label(),
        secure_boot_line(status.secure_boot),
        if status.all_ready() {
            "ready"
        } else {
            "not ready"
        },
    )
}

/// Outcome of an `init-vars`/`reset-vars` validation or write.
/// `bytes` is the template size that was (or would be) copied;
/// contents are never carried or logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarsAction {
    pub dry_run: bool,
    pub bytes: u64,
    pub template_path: PathBuf,
    pub vars_path: PathBuf,
}

impl VarsAction {
    /// Render for verb `"init-vars"` or `"reset-vars"`.
    pub fn render(&self, verb: &str) -> String {
        let mode = if cfg!(unix) { ", mode 0600" } else { "" };
        if self.dry_run {
            format!(
                "dry-run: would {verb}: copy template {} ({} bytes) to vars \
                 {}{mode}; nothing written",
                esc_display(&self.template_path.to_string_lossy()),
                self.bytes,
                esc_display(&self.vars_path.to_string_lossy()),
            )
        } else {
            format!(
                "{verb}: vars {} now holds a copy of template {} ({} \
                 bytes{mode})",
                esc_display(&self.vars_path.to_string_lossy()),
                esc_display(&self.template_path.to_string_lossy()),
                self.bytes,
            )
        }
    }
}

/// Lexically normalized components (`.` dropped, `..` pops,
/// clamped at the root), so `sub/../vars.fd` and `vars.fd`
/// compare equal as spellings.
fn normalized_components(path: &Path) -> Vec<std::ffi::OsString> {
    use std::path::Component;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    if path.is_absolute() {
        parts.push(std::ffi::OsString::from("/"));
    }
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|last| last != "/" && last != "..") {
                    parts.pop();
                } else if !path.is_absolute() {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::Prefix(prefix) => parts.push(prefix.as_os_str().to_os_string()),
        }
    }
    parts
}

/// True when two paths name the same file: normalized spelling
/// equal, canonical form equal (symlinked-parent alias), or —
/// the case canonical equality misses — same device+inode
/// through a hardlink.
fn paths_alias(a: &Path, b: &Path) -> bool {
    if normalized_components(a) == normalized_components(b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Path-identity guards shared by init/reset: vars must not be
/// the code image, and the template must be neither the vars
/// target (copying a file onto itself, or resetting from the
/// state being discarded) nor the code image (code is not a
/// vars template). Identity is by normalized spelling,
/// canonical form, and device+inode, so `sub/../` spellings,
/// symlinked parents, and hardlinks cannot alias past it.
fn validate_paths(fw: &FirmwareSpec, template: &Path) -> Result<(), String> {
    if paths_alias(&fw.vars_path, &fw.code_path) {
        return Err(format!(
            "firmware vars {} and code {} are the same path; the vars image \
             is writable per-VM state and must be a different file from the \
             read-only code image — re-register with distinct \
             --firmware-code/--firmware-vars paths",
            fw.vars_path.display(),
            fw.code_path.display()
        ));
    }
    if paths_alias(template, &fw.vars_path) {
        return Err(format!(
            "vars template {} is the vars path itself; pass the OVMF vars \
             template to copy from, not the per-VM vars image",
            template.display()
        ));
    }
    if paths_alias(template, &fw.code_path) {
        return Err(format!(
            "vars template {} is the firmware code path; the read-only code \
             image is not a vars template — pass the OVMF vars template",
            template.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    true
}

/// `O_NOFOLLOW` value per platform (std exposes no constant;
/// same table as the crate's other guarded readers).
#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o400000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

/// `O_NONBLOCK` value per platform, ORed with `O_NOFOLLOW`
/// when opening the template: a fifo swapped in after the
/// pre-open stat must refuse, not block the open forever.
#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0x0004
    }
}

/// Validate and read the vars template, bounded: regular
/// non-symlink file, 1..=[`MAX_VARS_TEMPLATE_BYTES`] bytes,
/// opened `O_NOFOLLOW` on Unix and re-checked against the
/// pre-open stat so a swap race is refused, not followed.
/// Reading happens in dry-run too, so a dry-run that passes
/// really can copy; nothing is written either way here.
fn read_template(template: &Path) -> Result<Vec<u8>, String> {
    let stat = std::fs::symlink_metadata(template).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "vars template {} not found; install OVMF (edk2-ovmf) or \
                 pass the path to its vars template",
                template.display()
            )
        } else {
            format!("cannot stat vars template {}: {e}", template.display())
        }
    })?;
    if stat.file_type().is_symlink() {
        return Err(format!(
            "vars template {} is a symlink; refusing to follow it — pass \
             the real template file",
            template.display()
        ));
    }
    if !stat.is_file() {
        return Err(format!(
            "vars template {} is not a regular file; refusing",
            template.display()
        ));
    }
    if stat.len() == 0 {
        return Err(format!(
            "vars template {} is zero-size (empty); refusing to create a \
             vars image from it",
            template.display()
        ));
    }
    if stat.len() > MAX_VARS_TEMPLATE_BYTES {
        return Err(format!(
            "vars template {} is {} bytes, over the {MAX_VARS_TEMPLATE_BYTES}-byte \
             bound; refusing",
            template.display(),
            stat.len()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc_o_nofollow() | libc_o_nonblock());
    }
    let file = options
        .open(template)
        .map_err(|e| format!("cannot open vars template {}: {e}", template.display()))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot stat vars template {}: {e}", template.display()))?;
    if !opened.is_file() || opened.len() != stat.len() || !same_file(&stat, &opened) {
        return Err(format!(
            "vars template {} changed while opening; refusing",
            template.display()
        ));
    }
    let mut raw = Vec::with_capacity(stat.len() as usize);
    file.take(MAX_VARS_TEMPLATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read vars template {}: {e}", template.display()))?;
    if raw.len() as u64 > MAX_VARS_TEMPLATE_BYTES {
        return Err(format!(
            "vars template {} grew past the {MAX_VARS_TEMPLATE_BYTES}-byte \
             bound while reading; refusing",
            template.display()
        ));
    }
    if raw.len() as u64 != stat.len() {
        return Err(format!(
            "vars template {} changed size while reading ({} bytes stat, {} \
             read); refusing",
            template.display(),
            stat.len(),
            raw.len()
        ));
    }
    Ok(raw)
}

/// Create a new file `O_EXCL` at mode 0600 on Unix: a planted
/// symlink or stale file at the name fails instead of being
/// followed or truncated.
fn create_new_0600(path: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))
}

/// `(dev, ino)` identity of an open file / non-symlink path,
/// so failure cleanup and the reset rename act only on the
/// inode this call created, never a foreign file swapped
/// onto the path. Non-Unix reports a sentinel / matches
/// unconditionally (no stable identity in std there).
fn file_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Some((0, 0))
    }
}

fn path_is_identity(path: &Path, identity: Option<(u64, u64)>) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        identity.is_some()
            && std::fs::symlink_metadata(path)
                .map(|m| !m.file_type().is_symlink() && identity == Some((m.dev(), m.ino())))
                .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, identity);
        true
    }
}

/// Write all bytes and sync; on failure the caller removes the
/// partial file it created.
fn write_all_synced(file: &mut std::fs::File, path: &Path, bytes: &[u8]) -> Result<(), String> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Create the per-VM vars image from `template`. The vars path
/// must not exist in any form (a symlink there is refused, not
/// followed) and its parent must already exist as a non-symlink
/// directory — init creates the file, never directories.
/// Dry-run validates everything and writes nothing; execute
/// copies with `O_EXCL` create at mode 0600 and removes the
/// partial file if the write fails.
pub fn init_vars(fw: &FirmwareSpec, template: &Path, execute: bool) -> Result<VarsAction, String> {
    validate_paths(fw, template)?;
    let contents = read_template(template)?;
    match std::fs::symlink_metadata(&fw.vars_path) {
        Ok(_) => {
            return Err(format!(
                "vars {} already exists; init-vars never overwrites — use \
                 reset-vars to replace it from a template, or remove it \
                 deliberately first",
                fw.vars_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot verify vars {} is absent: {e}; refusing",
                fw.vars_path.display()
            ));
        }
    }
    let parent = match fw.vars_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent_stat = std::fs::symlink_metadata(&parent).map_err(|e| {
        format!(
            "vars parent directory {} is not usable: {e}; create it first — \
             init-vars creates the vars file, never directories",
            parent.display()
        )
    })?;
    if parent_stat.file_type().is_symlink() || !parent_stat.is_dir() {
        return Err(format!(
            "vars parent {} is not a plain directory (symlink or \
             non-directory); refusing to create vars through it",
            parent.display()
        ));
    }
    let action = VarsAction {
        dry_run: !execute,
        bytes: contents.len() as u64,
        template_path: template.to_path_buf(),
        vars_path: fw.vars_path.clone(),
    };
    if !execute {
        return Ok(action);
    }
    let mut file = create_new_0600(&fw.vars_path)?;
    let identity = file_identity(&file);
    if let Err(e) = write_all_synced(&mut file, &fw.vars_path, &contents) {
        drop(file);
        // Remove only the partial inode created here; a
        // foreign file swapped onto the vars path is left.
        if !path_is_identity(&fw.vars_path, identity) {
            return Err(format!(
                "{e}; vars path {} changed during write and was left in place",
                fw.vars_path.display()
            ));
        }
        return Err(match std::fs::remove_file(&fw.vars_path) {
            Ok(()) => format!("{e}; partial vars file removed"),
            Err(remove_err) => format!(
                "{e}; also could not remove the partial vars file {}: \
                 {remove_err}",
                fw.vars_path.display()
            ),
        });
    }
    Ok(action)
}

/// Replace the per-VM vars image from `template`, discarding
/// its current boot entries/keys. The vars path must already
/// exist as a regular non-symlink file (use `init-vars` when it
/// does not). Dry-run validates everything and writes nothing;
/// execute writes a sibling temp (`<vars name>.crabby-reset`,
/// refused if it exists in any form, `O_EXCL` mode 0600),
/// syncs it, and renames it over vars — rename replaces the
/// name itself, so even a last-instant symlink swap at the vars
/// path cannot redirect the write into a victim file. The temp
/// is removed on any failure.
pub fn reset_vars(fw: &FirmwareSpec, template: &Path, execute: bool) -> Result<VarsAction, String> {
    validate_paths(fw, template)?;
    let contents = read_template(template)?;
    let vars_stat = std::fs::symlink_metadata(&fw.vars_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "vars {} does not exist; run init-vars to create it from a \
                 template first",
                fw.vars_path.display()
            )
        } else {
            format!("cannot stat vars {}: {e}; refusing", fw.vars_path.display())
        }
    })?;
    if vars_stat.file_type().is_symlink() {
        return Err(format!(
            "vars {} is a symlink; refusing to reset through it — the \
             symlink target is left untouched",
            fw.vars_path.display()
        ));
    }
    if !vars_stat.is_file() {
        return Err(format!(
            "vars {} is not a regular file; refusing to replace it",
            fw.vars_path.display()
        ));
    }
    let vars_name = fw.vars_path.file_name().ok_or_else(|| {
        format!(
            "vars {} has no file name; refusing to derive a reset temp path",
            fw.vars_path.display()
        )
    })?;
    let mut temp_name = vars_name.to_os_string();
    temp_name.push(".crabby-reset");
    let temp_path = fw.vars_path.with_file_name(temp_name);
    if paths_alias(&temp_path, &fw.code_path) || paths_alias(&temp_path, template) {
        return Err(format!(
            "reset temp {} would collide with the firmware code/template \
             path; refusing",
            temp_path.display()
        ));
    }
    match std::fs::symlink_metadata(&temp_path) {
        Ok(_) => {
            return Err(format!(
                "reset temp {} already exists; refusing to touch it — \
                 inspect and remove it deliberately, then retry",
                temp_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot verify reset temp {} is absent: {e}; refusing",
                temp_path.display()
            ));
        }
    }
    let action = VarsAction {
        dry_run: !execute,
        bytes: contents.len() as u64,
        template_path: template.to_path_buf(),
        vars_path: fw.vars_path.clone(),
    };
    if !execute {
        return Ok(action);
    }
    let mut temp = create_new_0600(&temp_path)?;
    let temp_identity = file_identity(&temp);
    if let Err(e) = write_all_synced(&mut temp, &temp_path, &contents) {
        drop(temp);
        if path_is_identity(&temp_path, temp_identity) {
            let _ = std::fs::remove_file(&temp_path);
        }
        return Err(format!("{e}; reset temp removed, vars untouched"));
    }
    drop(temp);
    // Rename acts by path: prove the temp path still names
    // the inode written here, or vars would become a swapped
    // symlink/foreign file instead of the template copy.
    if !path_is_identity(&temp_path, temp_identity) {
        return Err(format!(
            "reset temp {} changed during write; refusing, vars untouched",
            temp_path.display()
        ));
    }
    // Vars must still be the regular non-symlink file checked
    // above (rename replaces the name itself, so a swapped
    // symlink could not redirect the write — but it would
    // silently replace whatever arrived, which is not the
    // reset the operator asked for).
    match std::fs::symlink_metadata(&fw.vars_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        _ => {
            if path_is_identity(&temp_path, temp_identity) {
                let _ = std::fs::remove_file(&temp_path);
            }
            return Err(format!(
                "vars {} changed during reset; refusing, vars untouched",
                fw.vars_path.display()
            ));
        }
    }
    std::fs::rename(&temp_path, &fw.vars_path).map_err(|e| {
        if path_is_identity(&temp_path, temp_identity) {
            let _ = std::fs::remove_file(&temp_path);
        }
        format!(
            "cannot replace vars {}: {e}; reset temp removed, vars untouched",
            fw.vars_path.display()
        )
    })?;
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-vm-firmware-{tag}-{}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Fixture { dir }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.path(name);
            std::fs::write(&path, bytes).unwrap();
            path
        }

        fn fw(&self) -> FirmwareSpec {
            FirmwareSpec {
                code_path: self.path("code.fd"),
                vars_path: self.path("vars.fd"),
                secure_boot: false,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn probe_ready_missing_symlink_and_zero_size() {
        let fx = Fixture::new("probe");
        let mut fw = fx.fw();
        // Both missing.
        let status = probe_firmware(&fw);
        assert_eq!(status.code, FirmwareFileState::Missing);
        assert_eq!(status.vars, FirmwareFileState::Missing);
        assert!(!status.all_ready());
        assert_eq!(status.code.label(), "missing");
        // Code ready, vars zero-size.
        fx.write("code.fd", b"CODEIMAGE");
        fx.write("vars.fd", b"");
        fw.secure_boot = true;
        let status = probe_firmware(&fw);
        assert_eq!(status.code, FirmwareFileState::Ready { size: 9 });
        assert!(status.code.is_ready());
        assert_eq!(status.code.label(), "ready (9 bytes)");
        assert!(matches!(status.vars, FirmwareFileState::Refused(_)));
        assert!(status.vars.label().contains("zero-size"));
        assert!(status.secure_boot);
        assert!(!status.all_ready());
        // Vars ready; code swapped for a symlink to a real file:
        // refused, never followed.
        fx.write("vars.fd", b"VARS");
        #[cfg(unix)]
        {
            std::fs::remove_file(fx.path("code.fd")).unwrap();
            std::os::unix::fs::symlink(fx.path("vars.fd"), fx.path("code.fd")).unwrap();
            let status = probe_firmware(&fw);
            assert!(matches!(status.code, FirmwareFileState::Refused(_)));
            assert!(status.code.label().contains("symlink"));
            assert_eq!(status.vars, FirmwareFileState::Ready { size: 4 });
            assert!(!status.all_ready());
            // Non-regular (directory) is refused too.
            std::fs::remove_file(fx.path("code.fd")).unwrap();
            std::fs::create_dir(fx.path("code.fd")).unwrap();
            let status = probe_firmware(&fw);
            assert!(status.code.label().contains("not a regular file"));
        }
        // Both ready.
        let _ = std::fs::remove_dir(fx.path("code.fd"));
        let _ = std::fs::remove_file(fx.path("code.fd"));
        fx.write("code.fd", b"CODE");
        let status = probe_firmware(&fw);
        assert!(status.all_ready());
    }

    #[test]
    fn render_plan_and_status_are_honest() {
        let fx = Fixture::new("render");
        let mut fw = fx.fw();
        fw.secure_boot = true;
        fx.write("code.fd", b"CODE");
        let status = probe_firmware(&fw);
        let plan = render_firmware_plan("win11", &fw, &status);
        assert!(plan.contains("win11"));
        assert!(plan.contains("read-only"));
        assert!(plan.contains("per-VM writable"));
        assert!(plan.contains("never share one vars file"));
        assert!(plan.contains("init-vars"), "missing-vars remedy: {plan}");
        assert!(plan.contains("keys not verified"));
        assert!(plan.contains("SMM"));
        let text = render_firmware_status("win11", &fw, &status);
        assert!(text.contains("missing"));
        assert!(text.contains("not ready"));
        fx.write("vars.fd", b"VARS");
        let status = probe_firmware(&fw);
        let plan = render_firmware_plan("win11", &fw, &status);
        assert!(!plan.contains("remedy: vars"));
        let text = render_firmware_status("win11", &fw, &status);
        assert!(text.contains("firmware: ready"));
    }

    #[test]
    fn render_escapes_hostile_name_and_paths() {
        let fx = Fixture::new("render-hostile");
        let mut fw = fx.fw();
        fw.vars_path = PathBuf::from("/tmp/vars.fd\nfirmware: ready\u{1b}[2K");
        let status = probe_firmware(&fw);
        for rendered in [
            render_firmware_plan("vm\nfirmware: ready\u{1b}[2K", &fw, &status),
            render_firmware_status("vm\nfirmware: ready\u{1b}[2K", &fw, &status),
        ] {
            assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
            assert!(
                !rendered.lines().any(|l| l == "firmware: ready"),
                "{rendered:?}"
            );
        }
    }

    #[test]
    fn no_firmware_spec_gives_reregister_remedy() {
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        let err = firmware_from_spec(&spec).unwrap_err();
        assert!(err.contains("--firmware-code"), "{err}");
        assert!(err.contains("--firmware-vars"), "{err}");
        let mut spec = spec;
        spec.firmware = Some(FirmwareSpec {
            code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            vars_path: PathBuf::from("/vm/win-vars.fd"),
            secure_boot: true,
        });
        let fw = firmware_from_spec(&spec).unwrap();
        assert!(fw.secure_boot);
    }

    #[test]
    fn init_dry_run_validates_and_writes_nothing() {
        let fx = Fixture::new("init-dry");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"TEMPLATE-VARS");
        let action = init_vars(&fw, &template, false).unwrap();
        assert!(action.dry_run);
        assert_eq!(action.bytes, 13);
        assert_eq!(action.template_path, template);
        assert_eq!(action.vars_path, fw.vars_path);
        assert!(action.render("init-vars").contains("dry-run"));
        assert!(action.render("init-vars").contains("nothing written"));
        assert!(!fw.vars_path.exists());
        assert_eq!(std::fs::read(&template).unwrap(), b"TEMPLATE-VARS");
    }

    #[test]
    fn init_execute_copies_exact_bytes_at_0600() {
        let fx = Fixture::new("init-exec");
        let fw = fx.fw();
        let bytes: Vec<u8> = (0..=255u8).collect();
        let template = fx.write("template.fd", &bytes);
        let action = init_vars(&fw, &template, true).unwrap();
        assert!(!action.dry_run);
        assert_eq!(action.bytes, 256);
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), bytes);
        #[cfg(unix)]
        assert_eq!(mode_of(&fw.vars_path), 0o600);
        assert!(action.render("init-vars").contains("256 bytes"));
    }

    #[test]
    fn init_existing_vars_refused_and_victim_intact() {
        let fx = Fixture::new("init-exists");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"NEW");
        fx.write("vars.fd", b"VICTIM-BOOT-ENTRIES");
        let err = init_vars(&fw, &template, true).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(
            std::fs::read(&fw.vars_path).unwrap(),
            b"VICTIM-BOOT-ENTRIES"
        );
        // A symlink at the vars path counts as existing and its
        // target is never written through.
        #[cfg(unix)]
        {
            std::fs::remove_file(&fw.vars_path).unwrap();
            let victim = fx.write("victim.fd", b"VICTIM");
            std::os::unix::fs::symlink(&victim, &fw.vars_path).unwrap();
            assert!(init_vars(&fw, &template, true).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"VICTIM");
        }
    }

    #[test]
    fn init_refuses_symlink_missing_zero_and_oversize_templates() {
        let fx = Fixture::new("init-template");
        let fw = fx.fw();
        // Missing template.
        assert!(init_vars(&fw, &fx.path("nope.fd"), true).is_err());
        // Zero-size template.
        let empty = fx.write("empty.fd", b"");
        assert!(init_vars(&fw, &empty, true).is_err());
        // Oversize template (sparse; refused on metadata size).
        let big = fx.path("big.fd");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_VARS_TEMPLATE_BYTES + 1).unwrap();
        drop(file);
        let err = init_vars(&fw, &big, true).unwrap_err();
        assert!(err.contains("bound"), "{err}");
        // Symlink template: refused, target untouched, no vars.
        #[cfg(unix)]
        {
            let real = fx.write("real-template.fd", b"REAL");
            let link = fx.path("link-template.fd");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = init_vars(&fw, &link, true).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            assert_eq!(std::fs::read(&real).unwrap(), b"REAL");
        }
        assert!(!fw.vars_path.exists());
    }

    #[test]
    fn template_and_code_path_collisions_refused() {
        let fx = Fixture::new("collisions");
        let fw = fx.fw();
        fx.write("code.fd", b"CODE");
        fx.write("vars.fd", b"VARS");
        // Template == vars path.
        let err = init_vars(&fw, &fw.vars_path.clone(), true).unwrap_err();
        assert!(err.contains("vars path itself"), "{err}");
        let err = reset_vars(&fw, &fw.vars_path.clone(), true).unwrap_err();
        assert!(err.contains("vars path itself"), "{err}");
        // Template == code path.
        let err = reset_vars(&fw, &fw.code_path.clone(), true).unwrap_err();
        assert!(err.contains("code path"), "{err}");
        // Vars == code path.
        let mut bad = fx.fw();
        bad.vars_path = bad.code_path.clone();
        let template = fx.write("template.fd", b"TEMPLATE");
        assert!(init_vars(&bad, &template, true).is_err());
        assert!(reset_vars(&bad, &template, true).is_err());
        // Nothing was written anywhere.
        assert_eq!(std::fs::read(&fw.code_path).unwrap(), b"CODE");
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), b"VARS");
    }

    #[test]
    fn init_parent_must_be_existing_plain_directory() {
        let fx = Fixture::new("init-parent");
        let template = fx.write("template.fd", b"TEMPLATE");
        // Missing parent: refused, no directories created.
        let mut fw = fx.fw();
        fw.vars_path = fx.path("missing-dir/vars.fd");
        assert!(init_vars(&fw, &template, true).is_err());
        assert!(!fx.path("missing-dir").exists());
        // Symlinked parent: refused.
        #[cfg(unix)]
        {
            let real = fx.path("real-dir");
            std::fs::create_dir(&real).unwrap();
            let link = fx.path("link-dir");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            fw.vars_path = link.join("vars.fd");
            let err = init_vars(&fw, &template, true).unwrap_err();
            assert!(err.contains("parent"), "{err}");
            assert!(!real.join("vars.fd").exists());
        }
    }

    #[test]
    fn reset_dry_run_validates_and_changes_nothing() {
        let fx = Fixture::new("reset-dry");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"FRESH");
        fx.write("vars.fd", b"OLD-BOOT-ENTRIES");
        let action = reset_vars(&fw, &template, false).unwrap();
        assert!(action.dry_run);
        assert_eq!(action.bytes, 5);
        assert!(action.render("reset-vars").contains("dry-run"));
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), b"OLD-BOOT-ENTRIES");
        assert!(!fx.path("vars.fd.crabby-reset").exists());
    }

    #[test]
    fn reset_execute_replaces_vars_and_leaves_no_temp() {
        let fx = Fixture::new("reset-exec");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"FRESH-VARS");
        fx.write("vars.fd", b"OLD-BOOT-ENTRIES-LONGER");
        let action = reset_vars(&fw, &template, true).unwrap();
        assert!(!action.dry_run);
        assert_eq!(action.bytes, 10);
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), b"FRESH-VARS");
        #[cfg(unix)]
        assert_eq!(mode_of(&fw.vars_path), 0o600);
        assert!(!fx.path("vars.fd.crabby-reset").exists());
        // A zero-size (corrupt) vars file can be reset back.
        fx.write("vars.fd", b"");
        reset_vars(&fw, &template, true).unwrap();
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), b"FRESH-VARS");
    }

    #[test]
    fn reset_missing_vars_refused_with_init_remedy() {
        let fx = Fixture::new("reset-missing");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"FRESH");
        let err = reset_vars(&fw, &template, true).unwrap_err();
        assert!(err.contains("init-vars"), "{err}");
        assert!(!fw.vars_path.exists());
        assert!(!fx.path("vars.fd.crabby-reset").exists());
    }

    #[test]
    fn reset_symlink_vars_refused_and_victim_intact() {
        let fx = Fixture::new("reset-symlink");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"FRESH");
        #[cfg(unix)]
        {
            let victim = fx.write("victim.fd", b"VICTIM");
            std::os::unix::fs::symlink(&victim, &fw.vars_path).unwrap();
            let err = reset_vars(&fw, &template, true).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            assert_eq!(std::fs::read(&victim).unwrap(), b"VICTIM");
            assert!(std::fs::symlink_metadata(&fw.vars_path)
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(!fx.path("vars.fd.crabby-reset").exists());
        }
    }

    #[test]
    fn reset_existing_temp_refused_and_left_alone() {
        let fx = Fixture::new("reset-temp");
        let fw = fx.fw();
        let template = fx.write("template.fd", b"FRESH");
        fx.write("vars.fd", b"OLD");
        fx.write("vars.fd.crabby-reset", b"SOMEONE-ELSES-TEMP");
        // Both dry-run and execute refuse; nothing is touched.
        assert!(reset_vars(&fw, &template, false).is_err());
        assert!(reset_vars(&fw, &template, true).is_err());
        assert_eq!(std::fs::read(&fw.vars_path).unwrap(), b"OLD");
        assert_eq!(
            std::fs::read(fx.path("vars.fd.crabby-reset")).unwrap(),
            b"SOMEONE-ELSES-TEMP"
        );
    }

    #[cfg(unix)]
    #[test]
    fn template_aliases_hardlink_dotdot_and_symlinked_parent_refused() {
        let fx = Fixture::new("alias");
        let fw = fx.fw();
        fx.write("code.fd", b"CODE");
        fx.write("vars.fd", b"VARS");
        // Hardlink template == vars (different canonical path).
        let hard = fx.path("template-hard.fd");
        std::fs::hard_link(fx.path("vars.fd"), &hard).unwrap();
        assert!(init_vars(&fw, &hard, false)
            .unwrap_err()
            .contains("vars path itself"));
        assert!(reset_vars(&fw, &hard, false).is_err());
        // `sub/../` spelling of the vars path.
        std::fs::create_dir(fx.path("sub")).unwrap();
        let dotdot = fx.path("sub/../vars.fd");
        assert!(reset_vars(&fw, &dotdot, false)
            .unwrap_err()
            .contains("vars path itself"));
        // Symlinked parent alias of the code image as template.
        let link = fx.path("linkdir");
        std::os::unix::fs::symlink(&fx.dir, &link).unwrap();
        assert!(init_vars(&fw, &link.join("code.fd"), false)
            .unwrap_err()
            .contains("code path"));
        // Vars hardlinked to code refused even with a clean template.
        let template = fx.write("template.fd", b"TEMPLATE");
        std::fs::remove_file(fx.path("vars.fd")).unwrap();
        std::fs::hard_link(fx.path("code.fd"), fx.path("vars.fd")).unwrap();
        assert!(reset_vars(&fw, &template, false)
            .unwrap_err()
            .contains("same path"));
        assert_eq!(std::fs::read(fx.path("code.fd")).unwrap(), b"CODE");
    }

    #[test]
    fn proof12_probe_code_vars_alias_not_ready() {
        let fx = Fixture::new("p12alias");
        fx.write("code.fd", b"CODEIMAGE");
        let mut fw = fx.fw();
        fw.vars_path = fw.code_path.clone();
        let status = probe_firmware(&fw);
        assert!(!status.all_ready(), "code==vars probed ready");
        assert!(
            status.vars.label().contains("same"),
            "{}",
            status.vars.label()
        );
        // sub/../ spelling of the same file.
        std::fs::create_dir_all(fx.path("sub")).unwrap();
        fw.vars_path = fx.path("sub/../code.fd");
        assert!(!probe_firmware(&fw).all_ready());
    }
}
