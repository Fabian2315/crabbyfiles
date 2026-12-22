//! Looking Glass planning: IVSHMEM shared-memory sizing, the QEMU
//! device fragment, the tmpfiles.d line that creates the shared
//! file, and the host client config — as a dry-run plan.
//!
//! Honest scope: Looking Glass copies the guest framebuffer through
//! shared memory to a host client, which only pays off with a
//! passed-through GPU (see the VFIO planning slice) and the
//! Looking Glass host service running inside the guest. This
//! module sizes and validates that setup and emits the pieces as
//! data. [`prepare_shm_file`] creates the shared file itself,
//! guarded (exact size, 0660, existing path/symlink refused),
//! and [`plan_client_spawn`]/[`spawn_client`] spawn the host
//! client guarded (preflighted shm/config/binary, filtered
//! env, timeout, capped capture); nothing loads the kvmfr
//! module or installs anything in the guest, and no real
//! Looking Glass run is verified.

use crate::vm::GuestOs;
use std::path::{Path, PathBuf};

/// Read an existing config for comparison against the planned
/// contents, bounded to `expected_len + 1` bytes. Callers
/// size-gate by metadata first, but a fifo or multi-GB file
/// swapped in after that stat must not block the open or load
/// whole: the open is non-blocking with a regular-file
/// re-check, and the extra byte proves oversize.
fn read_existing_config(path: &Path, expected_len: usize) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    crate::textfmt::open_regular_file(path)?
        .take(expected_len as u64 + 1)
        .read_to_end(&mut buf)?;
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[derive(Clone, Debug)]
pub struct LookingGlassRequest {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub guest: GuestOs,
    /// Shared-memory file the IVSHMEM device maps. Must live on
    /// tmpfs (`/dev/shm/...`) for the copy to stay in RAM.
    pub shm_path: PathBuf,
    /// SPICE port for keyboard/mouse/audio. `None` means display
    /// only: no input reaches the guest through the client.
    pub spice_port: Option<u16>,
    pub client_binary: String,
}

impl Default for LookingGlassRequest {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            refresh_hz: 60,
            guest: GuestOs::Windows,
            shm_path: PathBuf::from("/dev/shm/looking-glass"),
            spice_port: Some(5900),
            client_binary: "looking-glass-client".into(),
        }
    }
}

/// IVSHMEM size in MiB for a resolution: two 32-bit frames plus
/// 10 MiB of header/queue overhead, rounded up to a power of two
/// (the device requires it). Matches the documented table:
/// 1920x1080 -> 32, 2560x1440 -> 64, 3840x2160 -> 128.
pub fn shm_size_mib(width: u32, height: u32) -> u32 {
    // Saturating throughout: plan-time validation bounds the
    // dimensions, but direct callers and spec probes may hand
    // in hostile values, and sizing must never panic or wrap
    // to a small file that then matches the expected size.
    let frames = u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(8);
    let needed = frames.saturating_add(10 * 1024 * 1024);
    let mut mib = 32u64;
    while mib.saturating_mul(1024 * 1024) < needed {
        mib = mib.saturating_mul(2);
        if mib > u64::from(u32::MAX) {
            return u32::MAX;
        }
    }
    mib as u32
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookingGlassPlan {
    pub shm_size_mib: u32,
    /// QEMU argv fragments to append to a VM plan.
    pub qemu_fragments: Vec<String>,
    /// tmpfiles.d line creating the shared file at boot. The user
    /// is a placeholder: whoever runs QEMU and the client.
    pub tmpfiles_line: String,
    /// `~/.config/looking-glass/client.ini` contents.
    pub client_ini: String,
    pub client_argv: Vec<String>,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

fn path_problems(path: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let shown = path.display().to_string();
    if !path.has_root() {
        problems.push(format!("shm path {shown} is not absolute"));
    }
    if shown.contains(',') {
        problems.push(format!(
            "shm path {shown} contains a comma, which QEMU option parsing would split on"
        ));
    }
    if shown.chars().any(|c| c.is_control() || c.is_whitespace()) {
        problems.push(
            "shm path contains whitespace or control characters (printed \
             prepare steps must stay shell-unambiguous)"
                .into(),
        );
    }
    if path.to_str().is_none() {
        problems.push("shm path must be valid UTF-8".into());
    }
    if shown.ends_with('/') {
        problems.push(format!("shm path {shown} names a directory, not a file"));
    }
    // A `..` component would let /dev/shm/../etc/... pass the
    // tmpfs prefix check while landing off tmpfs (Remy, #402).
    if path
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        problems.push(format!("shm path {shown} must not contain .. components"));
    }
    if path.file_name().is_none() {
        problems.push(format!("shm path {shown} names no file"));
    }
    problems
}

pub fn plan_looking_glass(req: &LookingGlassRequest) -> Result<LookingGlassPlan, Vec<String>> {
    let mut errors = Vec::new();
    if !(640..=7680).contains(&req.width) {
        errors.push(format!("width {} outside 640..=7680", req.width));
    }
    if !(480..=4320).contains(&req.height) {
        errors.push(format!("height {} outside 480..=4320", req.height));
    }
    if !(24..=360).contains(&req.refresh_hz) {
        errors.push(format!("refresh {} Hz outside 24..=360", req.refresh_hz));
    }
    errors.extend(path_problems(&req.shm_path));
    if let Some(port) = req.spice_port {
        if port < 1024 {
            errors.push(format!("SPICE port {port} is privileged; use 1024..=65535"));
        }
    }
    if req.client_binary.is_empty()
        || req
            .client_binary
            .chars()
            .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`'))
    {
        errors.push("client binary name is empty or contains shell metacharacters".into());
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let size = shm_size_mib(req.width, req.height);
    let shm = req.shm_path.display().to_string();
    let mut warnings = Vec::new();
    if !req.shm_path.starts_with("/dev/shm") {
        warnings.push(format!(
            "shm path {shm} is not under /dev/shm; off tmpfs the framebuffer copy hits disk"
        ));
    }
    if req.spice_port.is_none() {
        warnings.push(
            "no SPICE port: the client shows frames but keyboard/mouse/audio do not reach \
             the guest"
                .into(),
        );
    }
    if req.refresh_hz > 60 {
        warnings.push(format!(
            "{} Hz needs the guest display set to the same refresh and a client display \
             that can present it; the shared-memory copy itself is not the bottleneck",
            req.refresh_hz
        ));
    }

    let qemu_fragments = vec![
        "-object".into(),
        format!("memory-backend-file,id=ivshmem,share=on,mem-path={shm},size={size}M"),
        "-device".into(),
        "ivshmem-plain,memdev=ivshmem,bus=pcie.0".into(),
    ];
    // 0660 with the kvm group: QEMU and the client both need rw,
    // other local users get nothing (the file is a live framebuffer).
    let tmpfiles_line = format!("f {shm} 0660 <user> kvm -");
    let mut client_ini = format!("[app]\nshmFile={shm}\n");
    if let Some(port) = req.spice_port {
        client_ini.push_str(&format!("[spice]\nhost=127.0.0.1\nport={port}\n"));
    }

    let mut steps = vec![
        format!(
            "Create the shared file at boot via tmpfiles.d ({size} MiB for {}x{}): {tmpfiles_line} \
             (replace <user> with the account running QEMU and the client, and add it to the \
             kvm group)",
            req.width, req.height
        ),
        "Append the IVSHMEM fragments to the VM's QEMU argv; the guest needs a passed-through \
         GPU for this to beat SPICE display (see VFIO planning)"
            .into(),
        match req.guest {
            GuestOs::Windows => format!(
                "Install the Looking Glass host service inside the Windows guest and set the \
                 passed-through GPU's display to {}x{} @ {} Hz (a dummy plug may be needed \
                 if no monitor is attached)",
                req.width, req.height, req.refresh_hz
            ),
            GuestOs::Linux => format!(
                "Run the Looking Glass host inside the Linux guest at {}x{} @ {} Hz; it needs \
                 access to the passed-through GPU's framebuffer",
                req.width, req.height, req.refresh_hz
            ),
        },
    ];
    if let Some(port) = req.spice_port {
        steps.push(format!(
            "Expose SPICE on 127.0.0.1:{port} in the VM plan for keyboard/mouse/audio; keep it \
             loopback-only"
        ));
    }
    steps.push(
        "Write client.ini to ~/.config/looking-glass/client.ini and start the client after \
         the VM; Crabby spawns neither"
            .into(),
    );

    Ok(LookingGlassPlan {
        shm_size_mib: size,
        qemu_fragments,
        tmpfiles_line,
        client_ini,
        client_argv: vec![req.client_binary.clone()],
        steps,
        warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedShm {
    pub path: PathBuf,
    pub size_mib: u32,
    pub size_bytes: u64,
}

/// Create the IVSHMEM shared file for a validated request: exact
/// planned size, mode 0660 on Unix (the file is a live
/// framebuffer; other local users get nothing). Guarded: the
/// request must plan cleanly, the parent directory must already
/// exist, and an existing target — file, directory, or symlink,
/// dangling or not — is refused, never replaced or truncated
/// (a running VM/client may be mapping it). A partial file is
/// removed if sizing or permissions fail. Creates nothing else:
/// no tmpfiles.d entry, no client.ini, no client spawn.
pub fn prepare_shm_file(req: &LookingGlassRequest) -> Result<PreparedShm, Vec<String>> {
    let plan = plan_looking_glass(req)?;
    let path = &req.shm_path;
    let shown = path.display().to_string();
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    match parent {
        // `is_dir()` alone follows links: a symlinked parent
        // component would land the shm file in the link target.
        // The shared guard refuses that (canonical /dev/shm ->
        // /run/shm exempt); a missing parent keeps the hint.
        Some(parent) if parent.is_dir() => {
            crate::detection::refuse_symlinked_dir_components(parent, "shm parent directory")
                .map_err(|e| vec![e])?;
        }
        _ => {
            return Err(vec![format!(
                "shm parent directory of {shown} does not exist; create it (or use /dev/shm) first"
            )])
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(vec![format!(
                "shm path {shown} already exists; refusing to replace or truncate it \
                 (remove it yourself once no VM/client is using it)"
            )])
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(vec![format!("cannot inspect shm path {shown}: {e}")]),
    }
    let size_bytes = u64::from(plan.shm_size_mib) * 1024 * 1024;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o660);
    }
    let file = options
        .open(path)
        .map_err(|e| vec![format!("cannot create shm file {shown}: {e}")])?;
    let finish = |file: &std::fs::File| -> Result<(), String> {
        file.set_len(size_bytes)
            .map_err(|e| format!("cannot size shm file {shown} to {size_bytes} bytes: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Creation mode is masked by umask; set 0660 exactly.
            file.set_permissions(std::fs::Permissions::from_mode(0o660))
                .map_err(|e| format!("cannot set shm file {shown} mode 0660: {e}"))?;
        }
        Ok(())
    };
    if let Err(e) = finish(&file) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(vec![e]);
    }
    Ok(PreparedShm {
        path: path.clone(),
        size_mib: plan.shm_size_mib,
        size_bytes,
    })
}

/// Validated config contents for a request and the account that
/// runs QEMU and the client: the plan's `client.ini` plus the
/// tmpfiles.d line with the `<user>` placeholder replaced. The
/// user name is held to the portable login-name shape so it can
/// never smuggle extra tmpfiles.d fields or whitespace.
pub fn config_contents(
    req: &LookingGlassRequest,
    user: &str,
) -> Result<(String, String), Vec<String>> {
    let plan = plan_looking_glass(req)?;
    let valid_user = !user.is_empty()
        && user.len() <= 32
        && user
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && user
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if !valid_user {
        return Err(vec![format!(
            "user {user:?} is not a plain login name ([a-z_][a-z0-9_-]*, max 32)"
        )]);
    }
    let tmpfiles = format!("{}\n", plan.tmpfiles_line.replace("<user>", user));
    Ok((plan.client_ini, tmpfiles))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenConfig {
    pub client_ini_path: PathBuf,
    pub tmpfiles_path: PathBuf,
    /// False when the file already held exactly the planned
    /// contents (left untouched).
    pub client_ini_written: bool,
    pub tmpfiles_written: bool,
}

/// Write `client.ini` into `client_dir` and
/// `crabby-looking-glass.conf` into `tmpfiles_dir`, guarded:
/// both directories must be explicit, absolute, and already
/// exist (never an implicit real home or /etc); both targets
/// are preflighted before either is written, so a refusal
/// leaves no partial config; a symlinked or non-file target is
/// refused, as is a symlinked config directory (or parent
/// component); an existing file
/// with different contents is refused, never clobbered (it may be the user's own config);
/// an identical file is left untouched. Writes are atomic
/// (temp + rename, mode 0644). Installs nothing else: no
/// tmpfiles reload, no shm creation, no client spawn.
pub fn write_looking_glass_config(
    req: &LookingGlassRequest,
    user: &str,
    client_dir: &Path,
    tmpfiles_dir: &Path,
) -> Result<WrittenConfig, Vec<String>> {
    let (client_ini, tmpfiles) = config_contents(req, user)?;
    let targets = [
        (client_dir, "client.ini", client_ini),
        (tmpfiles_dir, "crabby-looking-glass.conf", tmpfiles),
    ];
    let mut errors = Vec::new();
    let mut pending: Vec<(PathBuf, String, bool)> = Vec::new();
    for (dir, name, contents) in &targets {
        if !dir.is_absolute() {
            errors.push(format!("config dir {} is not absolute", dir.display()));
            continue;
        }
        if let Err(e) = crate::detection::refuse_symlinked_dir_components(dir, "config dir") {
            errors.push(e);
            continue;
        }
        let path = dir.join(name);
        // No temp-path preflight: the write phase creates a
        // uniquely named temp with create_new, so a planted
        // link/fifo at any guessable temp name is inert.
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!(
                    "config target {} is a symlink; refusing to write through it",
                    path.display()
                ));
            }
            Ok(meta) if !meta.is_file() => {
                errors.push(format!(
                    "config target {} exists and is not a regular file",
                    path.display()
                ));
            }
            // Size gate before reading, mirroring the client
            // spawn preflight: an existing config whose length
            // differs cannot equal the planned contents, so a
            // multi-GB planted file is refused by length alone,
            // never read fully.
            Ok(meta) if meta.len() != contents.len() as u64 => {
                errors.push(format!(
                    "config target {} already exists with different contents; \
                     refusing to clobber it (edit or remove it yourself)",
                    path.display()
                ));
            }
            Ok(_) => match read_existing_config(&path, contents.len()) {
                Ok(existing) if existing == *contents => {
                    pending.push((path, contents.clone(), false));
                }
                Ok(_) => errors.push(format!(
                    "config target {} already exists with different contents; \
                     refusing to clobber it (edit or remove it yourself)",
                    path.display()
                )),
                Err(e) => errors.push(format!("cannot read {}: {e}", path.display())),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                pending.push((path, contents.clone(), true));
            }
            Err(e) => errors.push(format!("cannot inspect {}: {e}", path.display())),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut written = [false, false];
    for (index, (path, contents, needs_write)) in pending.iter().enumerate() {
        if !needs_write {
            continue;
        }
        if let Err(e) = write_config_file(path, contents) {
            return Err(vec![e]);
        }
        written[index] = true;
    }
    Ok(WrittenConfig {
        client_ini_path: pending[0].0.clone(),
        tmpfiles_path: pending[1].0.clone(),
        client_ini_written: written[0],
        tmpfiles_written: written[1],
    })
}

/// Atomically install one preflighted config file (temp +
/// rename, mode 0644 on Unix). Preflight proved the target
/// absent; the write phase must not trust that snapshot: the
/// temp file is uniquely named and created with `create_new`
/// (O_EXCL), so a symlink or fifo swapped onto a predictable
/// temp path after preflight is never written through or
/// blocked on, permissions are set on the open handle (never
/// by path), the parent components are re-checked, and the
/// target is published by hard link — which fails if a target
/// appeared since preflight — rather than by a rename that
/// would clobber it (rename is only the fallback for
/// filesystems without hard links, after an absence re-check;
/// that residual window is documented, as in file transfer).
/// Failure cleanup removes the temp only while it still names
/// the inode created here. Matches the clipboard-seam
/// writer's guarded-IO shape.
fn write_config_file(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::detection::refuse_symlinked_dir_components(parent, "config dir")?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_collision = String::new();
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        // From here the temp file is ours; remove it on any
        // failure so no partial config lingers — but only
        // while the temp path still names this inode.
        #[cfg(unix)]
        let temp_identity = {
            use std::os::unix::fs::MetadataExt;
            file.metadata().ok().map(|m| (m.dev(), m.ino()))
        };
        #[cfg(not(unix))]
        let temp_identity: Option<(u64, u64)> = Some((0, 0));
        let install = (|| -> Result<(), String> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Creation mode is masked by umask; set 0644
                // exactly, on the handle.
                file.set_permissions(std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| format!("cannot set {} mode 0644: {e}", tmp.display()))?;
            }
            file.write_all(contents.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
            drop(file);
            // The temp path must still name our inode before
            // anything is published from it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let still_ours = std::fs::symlink_metadata(&tmp)
                    .map(|m| {
                        !m.file_type().is_symlink() && temp_identity == Some((m.dev(), m.ino()))
                    })
                    .unwrap_or(false);
                if !still_ours {
                    return Err(format!(
                        "config temp {} changed during the write; refusing to install it",
                        tmp.display()
                    ));
                }
            }
            // The target was absent at preflight; anything
            // there now arrived during the write and is not
            // ours to replace. Hard-link publish fails
            // atomically if the target exists, closing the
            // check-then-rename window.
            match std::fs::hard_link(&tmp, path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        let published = std::fs::symlink_metadata(path)
                            .map(|m| {
                                !m.file_type().is_symlink()
                                    && temp_identity == Some((m.dev(), m.ino()))
                            })
                            .unwrap_or(false);
                        if !published {
                            let _ = std::fs::remove_file(path);
                            return Err(format!(
                                "config temp {} changed during install; refusing",
                                tmp.display()
                            ));
                        }
                    }
                    let _ = std::fs::remove_file(&tmp);
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                    "config target {} appeared during the write; \
                     refusing to clobber it (re-run to compare)",
                    path.display()
                )),
                Err(_) => {
                    // No hard links on this filesystem: absence
                    // re-check + rename (residual race, as
                    // documented above).
                    match std::fs::symlink_metadata(path) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(_) => {
                            return Err(format!(
                                "config target {} appeared during the write; \
                                 refusing to clobber it (re-run to compare)",
                                path.display()
                            ))
                        }
                        Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
                    }
                    std::fs::rename(&tmp, path)
                        .map_err(|e| format!("cannot install {}: {e}", path.display()))
                }
            }
        })();
        if install.is_err() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let still_ours = std::fs::symlink_metadata(&tmp)
                    .map(|m| {
                        !m.file_type().is_symlink() && temp_identity == Some((m.dev(), m.ino()))
                    })
                    .unwrap_or(false);
                if still_ours {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = temp_identity;
                let _ = std::fs::remove_file(&tmp);
            }
        }
        return install;
    }
    Err(format!(
        "cannot create a unique config temp file next to {}: {last_collision}",
        path.display()
    ))
}

/// Honest presence probe: is an executable named `name` in any of
/// `dirs`? Executes nothing.
pub fn client_present_in(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        // Windows executables carry their extension; a bare
        // name probe must try the usual suffixes.
        #[cfg(windows)]
        for ext in ["exe", "bat", "cmd", "com"] {
            let candidate = dir.join(format!("{name}.{ext}"));
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSpawnPlan {
    /// argv[0] is the resolved absolute client binary path.
    pub argv: Vec<String>,
    /// Environment set explicitly for the client. Display/session
    /// variables are passed through at spawn time from an
    /// allowlist; loader-injection variables never are.
    pub env: Vec<(String, String)>,
    pub client_ini_path: PathBuf,
    pub shm_path: PathBuf,
    pub shm_size_bytes: u64,
    pub warnings: Vec<String>,
}

/// Preflight a client spawn against live state, spawning
/// nothing: the request must plan cleanly, `client_dir` must be
/// an explicit absolute `.../looking-glass` directory (the
/// client reads `$XDG_CONFIG_HOME/looking-glass/client.ini`, so
/// the spawn pins `XDG_CONFIG_HOME` to its parent — never an
/// implicit real home), `client.ini` there must hold exactly
/// the planned contents (a differing config is the user's own;
/// refused, not silently used), the shm file must exist as a
/// regular non-symlink file of exactly the planned size (a
/// missing or wrong-size file means the VM side is not set up
/// as planned), and the client binary must resolve to an
/// executable file — an explicit absolute path in
/// `req.client_binary`, or a bare name probed in `path_dirs`.
pub fn plan_client_spawn(
    req: &LookingGlassRequest,
    client_dir: &Path,
    path_dirs: &[PathBuf],
) -> Result<ClientSpawnPlan, Vec<String>> {
    let plan = plan_looking_glass(req)?;
    let mut errors = Vec::new();
    if !client_dir.is_absolute() {
        errors.push(format!(
            "client dir {} is not absolute",
            client_dir.display()
        ));
    }
    if client_dir.file_name().is_none_or(|n| n != "looking-glass") {
        errors.push(format!(
            "client dir {} must end in looking-glass (the client reads \
             $XDG_CONFIG_HOME/looking-glass/client.ini)",
            client_dir.display()
        ));
    }
    if client_dir
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        errors.push(format!(
            "client dir {} is a symlink; refusing to spawn against it",
            client_dir.display()
        ));
    }
    if !client_dir.is_dir() {
        errors.push(format!(
            "client dir {} does not exist; write the config first",
            client_dir.display()
        ));
    }
    let client_ini_path = client_dir.join("client.ini");
    match std::fs::symlink_metadata(&client_ini_path) {
        Ok(meta) if meta.file_type().is_symlink() => errors.push(format!(
            "client.ini {} is a symlink; refusing to spawn against it",
            client_ini_path.display()
        )),
        Ok(meta) if !meta.is_file() => errors.push(format!(
            "client.ini {} exists and is not a regular file",
            client_ini_path.display()
        )),
        // Size gate before reading: a multi-GB ini is refused by
        // length alone, never read fully (Remy, #395).
        Ok(meta) if meta.len() != plan.client_ini.len() as u64 => errors.push(format!(
            "client.ini {} differs from the planned config; refusing to spawn \
             against a config this plan did not write (reconcile it yourself)",
            client_ini_path.display()
        )),
        Ok(_) => match read_existing_config(&client_ini_path, plan.client_ini.len()) {
            Ok(existing) if existing == plan.client_ini => {}
            Ok(_) => errors.push(format!(
                "client.ini {} differs from the planned config; refusing to spawn \
                 against a config this plan did not write (reconcile it yourself)",
                client_ini_path.display()
            )),
            Err(e) => errors.push(format!("cannot read {}: {e}", client_ini_path.display())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push(format!(
            "client.ini {} is missing; run write-config first",
            client_ini_path.display()
        )),
        Err(e) => errors.push(format!("cannot inspect {}: {e}", client_ini_path.display())),
    }
    let shm_size_bytes = u64::from(plan.shm_size_mib) * 1024 * 1024;
    match std::fs::symlink_metadata(&req.shm_path) {
        Ok(meta) if meta.file_type().is_symlink() => errors.push(format!(
            "shm path {} is a symlink; refusing to spawn against it",
            req.shm_path.display()
        )),
        Ok(meta) if !meta.is_file() => errors.push(format!(
            "shm path {} exists and is not a regular file",
            req.shm_path.display()
        )),
        Ok(meta) if meta.len() != shm_size_bytes => errors.push(format!(
            "shm file {} is {} bytes, plan needs {shm_size_bytes}; the VM side \
             is not set up as planned (prepare it, or fix the resolution)",
            req.shm_path.display(),
            meta.len()
        )),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push(format!(
            "shm file {} is missing; prepare it (and start the VM) first",
            req.shm_path.display()
        )),
        Err(e) => errors.push(format!(
            "cannot inspect shm path {}: {e}",
            req.shm_path.display()
        )),
    }
    let binary = if req.client_binary.contains('/') {
        let candidate = PathBuf::from(&req.client_binary);
        if candidate.is_absolute() && is_executable_file(&candidate) {
            Some(candidate)
        } else {
            errors.push(format!(
                "client binary {} is not an absolute executable file",
                req.client_binary
            ));
            None
        }
    } else {
        match client_present_in(&req.client_binary, path_dirs) {
            Some(found) => Some(found),
            None => {
                errors.push(format!(
                    "client binary {} not found executable on the probed PATH dirs",
                    req.client_binary
                ));
                None
            }
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let binary = binary.expect("binary resolved when no errors");
    let config_home = client_dir
        .parent()
        .expect("looking-glass dir has a parent")
        .to_path_buf();
    Ok(ClientSpawnPlan {
        argv: vec![binary.display().to_string()],
        env: vec![("XDG_CONFIG_HOME".into(), config_home.display().to_string())],
        client_ini_path,
        shm_path: req.shm_path.clone(),
        shm_size_bytes,
        warnings: plan.warnings,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Session variables the client legitimately needs to reach the
/// display. Everything else is cleared, so `LD_*`/`DYLD_*`
/// loader injection and unrelated secrets in the parent
/// environment never reach the client.
const CLIENT_ENV_PASSTHROUGH: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XAUTHORITY",
    "HOME",
    "PATH",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    "LC_ALL",
];

const CLIENT_CAPTURE_CAP: usize = 64 * 1024;

/// Spawn the client from a preflighted plan. The plan shape is
/// re-validated (exactly one argv entry, allowlisted env keys)
/// and live state is re-checked at spawn (binary still
/// executable, shm still the planned regular file, client.ini
/// still a regular non-symlink file; its contents are the
/// caller's preflight and are not re-read here). Output is captured up to a cap with
/// truncation flagged; on timeout the direct child is killed.
/// This proves spawn plumbing only — no guest host service or
/// real frame flow is verified.
pub fn spawn_client(
    plan: &ClientSpawnPlan,
    timeout: std::time::Duration,
) -> Result<ClientOutcome, Vec<String>> {
    // Re-validate the plan shape: fields are pub, so a
    // hand-built plan must not panic on empty argv, smuggle
    // extra arguments, or inject loader variables past the
    // env allowlist (Remy, #395). Only the exact shape
    // plan_client_spawn emits may spawn.
    if plan.argv.len() != 1 {
        return Err(vec![format!(
            "client spawn plan argv must hold exactly the binary, got {} entries",
            plan.argv.len()
        )]);
    }
    for (key, _) in &plan.env {
        if key != "XDG_CONFIG_HOME" && !CLIENT_ENV_PASSTHROUGH.contains(&key.as_str()) {
            return Err(vec![format!(
                "client spawn plan env key {key:?} is not allowlisted; refusing to spawn"
            )]);
        }
    }
    match std::fs::symlink_metadata(&plan.client_ini_path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        _ => {
            return Err(vec![format!(
                "client.ini {} changed since preflight; refusing to spawn",
                plan.client_ini_path.display()
            )])
        }
    }
    let binary = PathBuf::from(&plan.argv[0]);
    if !is_executable_file(&binary) {
        return Err(vec![format!(
            "client binary {} is no longer an executable file",
            binary.display()
        )]);
    }
    match std::fs::symlink_metadata(&plan.shm_path) {
        Ok(meta)
            if meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() == plan.shm_size_bytes => {}
        _ => {
            return Err(vec![format!(
                "shm file {} changed since preflight; refusing to spawn",
                plan.shm_path.display()
            )])
        }
    }
    let mut command = std::process::Command::new(&binary);
    command
        .args(&plan.argv[1..])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for key in CLIENT_ENV_PASSTHROUGH {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for (key, value) in &plan.env {
        command.env(key, value);
    }
    let mut child = command
        .spawn()
        .map_err(|e| vec![format!("cannot spawn {}: {e}", binary.display())])?;
    // Readers report over a channel so a grandchild holding the
    // pipe open after the client exits (or is killed) cannot
    // hang the spawn; late output past the grace wait is dropped.
    let (tx, rx) = std::sync::mpsc::channel::<(bool, String, bool)>();
    if let Some(pipe) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let (text, truncated) = read_capped(pipe);
            let _ = tx.send((true, text, truncated));
        });
    }
    if let Some(pipe) = child.stderr.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let (text, truncated) = read_capped(pipe);
            let _ = tx.send((false, text, truncated));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + timeout;
    let (exit_code, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code(), false),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    break (status.and_then(|s| s.code()), true);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(vec![format!("cannot wait for client: {e}")]),
        }
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let grace = std::time::Instant::now() + std::time::Duration::from_secs(2);
    for _ in 0..2 {
        let wait = grace.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(wait) {
            Ok((true, text, truncated)) => {
                stdout = text;
                stdout_truncated = truncated;
            }
            Ok((false, text, truncated)) => {
                stderr = text;
                stderr_truncated = truncated;
            }
            Err(_) => break,
        }
    }
    Ok(ClientOutcome {
        exit_code,
        timed_out,
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
    })
}

fn read_capped<R: std::io::Read>(mut pipe: R) -> (String, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < CLIENT_CAPTURE_CAP {
                    let take = (CLIENT_CAPTURE_CAP - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    truncated |= take < n;
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&kept).into_owned(), truncated)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        // No mode bits off Unix: executability is the
        // extension, and an extensionless file is not a
        // program Windows would run.
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
            ["exe", "bat", "cmd", "com"]
                .iter()
                .any(|x| e.eq_ignore_ascii_case(x))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn existing_config_read_refuses_fifo_and_oversize() {
        let dir = std::env::temp_dir().join(format!("crabby-lg-readcfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A fifo swapped in after the caller's size gate must
        // refuse, never block the compare read.
        let fifo = dir.join("client.ini");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(read_existing_config(&fifo, 16).is_err());
        // Oversize is proven by the extra byte, not loaded whole.
        let big = dir.join("big.ini");
        std::fs::write(&big, vec![b'x'; 4096]).unwrap();
        assert_eq!(read_existing_config(&big, 16).unwrap().len(), 17);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shm_size_matches_documented_table() {
        assert_eq!(shm_size_mib(1920, 1080), 32);
        assert_eq!(shm_size_mib(2560, 1440), 64);
        assert_eq!(shm_size_mib(3840, 2160), 128);
        assert_eq!(shm_size_mib(1280, 720), 32);
        assert_eq!(shm_size_mib(7680, 4320), 512);
    }

    #[test]
    fn shm_size_hostile_dimensions_saturate_not_overflow() {
        // Direct API / hand-built spec dimensions bypass the
        // plan-time range check (vm_status probes a spec as-is):
        // sizing must saturate, never panic or wrap to a small
        // file that then looks like the expected size.
        assert_eq!(shm_size_mib(u32::MAX, u32::MAX), u32::MAX);
        assert_eq!(shm_size_mib(u32::MAX, 4320), 268_435_456);
        assert_eq!(shm_size_mib(0, 0), 32);
    }

    #[test]
    fn default_plan_fragments_and_config() {
        let plan = plan_looking_glass(&LookingGlassRequest::default()).unwrap();
        assert_eq!(plan.shm_size_mib, 32);
        let joined = plan.qemu_fragments.join(" ");
        assert!(joined.contains("memory-backend-file,id=ivshmem,share=on"));
        assert!(joined.contains("mem-path=/dev/shm/looking-glass,size=32M"));
        assert!(joined.contains("ivshmem-plain,memdev=ivshmem"));
        assert_eq!(
            plan.tmpfiles_line,
            "f /dev/shm/looking-glass 0660 <user> kvm -"
        );
        assert!(plan.client_ini.contains("shmFile=/dev/shm/looking-glass"));
        assert!(plan.client_ini.contains("port=5900"));
        assert_eq!(plan.client_argv, vec!["looking-glass-client".to_string()]);
        assert!(plan.warnings.is_empty());
        assert!(plan.steps.iter().any(|s| s.contains("host service")));
    }

    #[test]
    fn invalid_requests_are_refused_with_reasons() {
        let mut req = LookingGlassRequest {
            width: 320,
            refresh_hz: 1000,
            spice_port: Some(80),
            ..Default::default()
        };
        req.shm_path = PathBuf::from("relative,path");
        let errors = plan_looking_glass(&req).unwrap_err();
        assert!(errors.iter().any(|e| e.contains("width")), "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("refresh")), "{errors:?}");
        assert!(
            errors.iter().any(|e| e.contains("privileged")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("not absolute")),
            "{errors:?}"
        );
        assert!(errors.iter().any(|e| e.contains("comma")), "{errors:?}");
    }

    #[test]
    fn warnings_for_off_tmpfs_no_spice_and_high_refresh() {
        let req = LookingGlassRequest {
            shm_path: PathBuf::from("/var/tmp/lg"),
            spice_port: None,
            refresh_hz: 144,
            ..Default::default()
        };
        let plan = plan_looking_glass(&req).unwrap();
        assert_eq!(plan.warnings.len(), 3, "{:?}", plan.warnings);
        assert!(!plan.client_ini.contains("[spice]"));
    }

    #[test]
    fn prepare_creates_exact_size_and_refuses_existing() {
        let dir = std::env::temp_dir().join(format!("crabby-lg-prepare-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let req = LookingGlassRequest {
            shm_path: dir.join("looking-glass"),
            ..Default::default()
        };
        let prepared = prepare_shm_file(&req).unwrap();
        assert_eq!(prepared.size_mib, 32);
        assert_eq!(prepared.size_bytes, 32 * 1024 * 1024);
        assert_eq!(
            std::fs::metadata(&prepared.path).unwrap().len(),
            prepared.size_bytes
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&prepared.path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o660
            );
        }
        // Second run refuses and leaves the file untouched.
        let errors = prepare_shm_file(&req).unwrap_err();
        assert!(errors[0].contains("already exists"), "{errors:?}");
        assert_eq!(
            std::fs::metadata(&prepared.path).unwrap().len(),
            prepared.size_bytes
        );
        // Missing parent and invalid request are refused, nothing created.
        let missing = LookingGlassRequest {
            shm_path: dir.join("nope").join("lg"),
            ..Default::default()
        };
        assert!(prepare_shm_file(&missing).unwrap_err()[0].contains("parent"));
        let invalid = LookingGlassRequest {
            width: 320,
            shm_path: dir.join("lg2"),
            ..Default::default()
        };
        assert!(prepare_shm_file(&invalid).is_err());
        assert!(!dir.join("lg2").exists());
        #[cfg(unix)]
        {
            // A dangling symlink at the target is refused, not followed.
            std::os::unix::fs::symlink(dir.join("gone"), dir.join("lg3")).unwrap();
            let linked = LookingGlassRequest {
                shm_path: dir.join("lg3"),
                ..Default::default()
            };
            assert!(prepare_shm_file(&linked).unwrap_err()[0].contains("already exists"));
            assert!(!dir.join("gone").exists());
            // A symlinked parent component is refused: the shm
            // file must not land in the link target.
            let victim = dir.join("victim");
            std::fs::create_dir_all(&victim).unwrap();
            std::os::unix::fs::symlink(&victim, dir.join("linkdir")).unwrap();
            let via_link = LookingGlassRequest {
                shm_path: dir.join("linkdir").join("lg4"),
                ..Default::default()
            };
            let errors = prepare_shm_file(&via_link).unwrap_err();
            assert!(errors[0].contains("symlinked component"), "{errors:?}");
            assert!(!victim.join("lg4").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_config_guarded_and_no_clobber() {
        let dir = std::env::temp_dir().join(format!("crabby-lg-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let client_dir = dir.join("looking-glass");
        let tmpfiles_dir = dir.join("tmpfiles.d");
        std::fs::create_dir_all(&client_dir).unwrap();
        std::fs::create_dir_all(&tmpfiles_dir).unwrap();
        let req = LookingGlassRequest::default();
        // Bad user names never reach the tmpfiles line.
        for bad in ["", "Root", "a b", "a;kvm", "-x", "a/b"] {
            assert!(config_contents(&req, bad).is_err(), "{bad:?}");
        }
        let written =
            write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap();
        assert!(written.client_ini_written && written.tmpfiles_written);
        assert!(std::fs::read_to_string(&written.client_ini_path)
            .unwrap()
            .contains("shmFile=/dev/shm/looking-glass"));
        assert_eq!(
            std::fs::read_to_string(&written.tmpfiles_path).unwrap(),
            "f /dev/shm/looking-glass 0660 crabby kvm -\n"
        );
        // Identical re-run is a no-op, not a rewrite.
        let again = write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap();
        assert!(!again.client_ini_written && !again.tmpfiles_written);
        // Differing existing config refuses both writes (preflight).
        std::fs::write(&written.client_ini_path, "[app]\nshmFile=/mine\n").unwrap();
        std::fs::remove_file(&written.tmpfiles_path).unwrap();
        let errors =
            write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap_err();
        assert!(errors[0].contains("refusing to clobber"), "{errors:?}");
        assert!(
            !written.tmpfiles_path.exists(),
            "preflight refusal must leave no partial config"
        );
        // Relative and missing dirs are refused.
        assert!(
            write_looking_glass_config(&req, "crabby", Path::new("rel"), &tmpfiles_dir)
                .unwrap_err()[0]
                .contains("not absolute")
        );
        assert!(
            write_looking_glass_config(&req, "crabby", &dir.join("nope"), &tmpfiles_dir)
                .unwrap_err()[0]
                .contains("does not exist")
        );
        #[cfg(unix)]
        {
            // Symlinked target is refused, not written through.
            std::fs::remove_file(&written.client_ini_path).unwrap();
            std::os::unix::fs::symlink(dir.join("elsewhere.ini"), &written.client_ini_path)
                .unwrap();
            let errors =
                write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap_err();
            assert!(errors[0].contains("symlink"), "{errors:?}");
            assert!(!dir.join("elsewhere.ini").exists());
            // Symlinked config dir is refused, not written through.
            std::fs::remove_file(&written.client_ini_path).unwrap();
            let target = dir.join("target");
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, dir.join("linked")).unwrap();
            let errors =
                write_looking_glass_config(&req, "crabby", &dir.join("linked"), &tmpfiles_dir)
                    .unwrap_err();
            assert!(errors[0].contains("symlinked component"), "{errors:?}");
            assert!(!target.join("client.ini").exists());
            // A pre-planted symlink at the old predictable temp
            // path is inert: the write uses a unique create_new
            // temp, so the victim stays intact and the config
            // lands as a plain file.
            let victim = dir.join("victim.ini");
            std::fs::write(&victim, "keep\n").unwrap();
            let tmp = written
                .client_ini_path
                .with_extension(format!("crabby-tmp-{}", std::process::id()));
            std::os::unix::fs::symlink(&victim, &tmp).unwrap();
            let written =
                write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap();
            assert!(written.client_ini_written && written.tmpfiles_written);
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
            assert!(!std::fs::symlink_metadata(&written.client_ini_path)
                .unwrap()
                .file_type()
                .is_symlink());
            std::fs::remove_file(&tmp).unwrap();
            std::fs::remove_file(&written.client_ini_path).unwrap();
            std::fs::remove_file(&written.tmpfiles_path).unwrap();
            // Publish never clobbers a target that appeared
            // after preflight: hard-link publish fails on the
            // existing name and the foreign file stays intact
            // (a rename would have replaced it).
            std::fs::write(&written.client_ini_path, "foreign\n").unwrap();
            let err = write_config_file(&written.client_ini_path, "[app]\n").unwrap_err();
            assert!(err.contains("appeared during the write"), "{err}");
            assert_eq!(
                std::fs::read_to_string(&written.client_ini_path).unwrap(),
                "foreign\n"
            );
            std::fs::remove_file(&written.client_ini_path).unwrap();
        }
        // Oversized existing config is refused by the length
        // gate, intact, with no partial config.
        let big = std::fs::File::create(&written.client_ini_path).unwrap();
        big.set_len(1024 * 1024).unwrap();
        drop(big);
        let errors =
            write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap_err();
        assert!(errors[0].contains("refusing to clobber"), "{errors:?}");
        assert_eq!(
            std::fs::metadata(&written.client_ini_path).unwrap().len(),
            1024 * 1024
        );
        assert!(!written.tmpfiles_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_probe_finds_only_executables() {
        let dir = std::env::temp_dir().join(format!("crabby-lg-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let plain = dir.join("looking-glass-client");
        std::fs::write(&plain, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            client_present_in("looking-glass-client", &[dir.clone()]),
            None,
            "non-executable file must not count"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                client_present_in("looking-glass-client", &[dir.clone()]),
                Some(plain)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn client_spawn_preflight_and_fake_client() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-lg-client-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let client_dir = dir.join("config").join("looking-glass");
        let tmpfiles_dir = dir.join("tmpfiles");
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&client_dir).unwrap();
        std::fs::create_dir_all(&tmpfiles_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake = bin_dir.join("looking-glass-client");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho \"config=$XDG_CONFIG_HOME\"\necho \"ld=${LD_PRELOAD:-unset}\"\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let req = LookingGlassRequest {
            shm_path: dir.join("looking-glass-shm"),
            ..LookingGlassRequest::default()
        };
        // Nothing set up yet: missing ini + missing shm, both named.
        let errors = plan_client_spawn(&req, &client_dir, &[bin_dir.clone()]).unwrap_err();
        assert_eq!(errors.len(), 2, "{errors:?}");
        write_looking_glass_config(&req, "crabby", &client_dir, &tmpfiles_dir).unwrap();
        // Ini present, shm still missing.
        let errors = plan_client_spawn(&req, &client_dir, &[bin_dir.clone()]).unwrap_err();
        assert!(errors[0].contains("shm file"), "{errors:?}");
        prepare_shm_file(&req).unwrap();
        // Binary absent from probed dirs.
        let errors = plan_client_spawn(&req, &client_dir, &[]).unwrap_err();
        assert!(errors[0].contains("not found"), "{errors:?}");
        // Wrong client dir shape.
        let errors = plan_client_spawn(&req, &dir.join("config"), &[bin_dir.clone()]).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("must end in")),
            "{errors:?}"
        );
        let plan = plan_client_spawn(&req, &client_dir, &[bin_dir.clone()]).unwrap();
        assert_eq!(plan.argv, vec![fake.display().to_string()]);
        assert_eq!(
            plan.env,
            vec![(
                "XDG_CONFIG_HOME".to_string(),
                dir.join("config").display().to_string()
            )]
        );
        let outcome = spawn_client(&plan, std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(!outcome.timed_out);
        assert!(
            outcome
                .stdout
                .contains(&format!("config={}", dir.join("config").display())),
            "{}",
            outcome.stdout
        );
        assert!(outcome.stdout.contains("ld=unset"), "{}", outcome.stdout);
        // Hand-built hostile plans are refused, never panicked on.
        let mut hostile = plan.clone();
        hostile.argv.clear();
        assert!(spawn_client(&hostile, std::time::Duration::from_secs(1)).is_err());
        hostile.argv = vec![plan.argv[0].clone(), "--evil".into()];
        assert!(spawn_client(&hostile, std::time::Duration::from_secs(1)).is_err());
        hostile.argv = plan.argv.clone();
        hostile
            .env
            .push(("LD_PRELOAD".into(), "/tmp/evil.so".into()));
        let errors = spawn_client(&hostile, std::time::Duration::from_secs(1)).unwrap_err();
        assert!(errors[0].contains("not allowlisted"), "{errors:?}");
        // Differing ini is refused at preflight.
        std::fs::write(client_dir.join("client.ini"), "[app]\nshmFile=/mine\n").unwrap();
        let errors = plan_client_spawn(&req, &client_dir, &[bin_dir.clone()]).unwrap_err();
        assert!(errors[0].contains("differs"), "{errors:?}");
        // Timeout kills a hanging client.
        std::fs::write(&fake, "#!/bin/sh\nsleep 30\n").unwrap();
        let outcome = spawn_client(&plan, std::time::Duration::from_millis(200)).unwrap();
        assert!(outcome.timed_out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The write phase runs after preflight, so a link or fifo
    /// swapped onto the (predictable) temp path in between must
    /// not be written through or block the install: the victim
    /// stays intact and the config still lands as a plain file.
    #[cfg(unix)]
    #[test]
    fn config_write_survives_temp_path_swap() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-lg-tmpswap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("client.ini");
        let predictable_tmp = target.with_extension(format!("crabby-tmp-{}", std::process::id()));
        // Symlink swap: victim must not be truncated/written.
        let victim = dir.join("victim.ini");
        std::fs::write(&victim, "keep\n").unwrap();
        std::os::unix::fs::symlink(&victim, &predictable_tmp).unwrap();
        write_config_file(&target, "[app]\n").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "[app]\n");
        assert!(
            !std::fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink(),
            "installed config must be a plain file, not the planted link"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Fifo swap: install must complete, never block on open.
        std::fs::remove_file(&target).unwrap();
        std::fs::remove_file(&predictable_tmp).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&predictable_tmp)
            .status()
            .unwrap()
            .success());
        write_config_file(&target, "[app]\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "[app]\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
