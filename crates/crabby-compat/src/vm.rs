//! Seamless-VM design subset: spec, validation against host
//! capabilities, a QEMU dry-run plan, and the guest-agent state
//! machine that "seamless" (per-window integration, shared
//! clipboard, drag-and-drop) actually depends on.
//!
//! Honest scope: this builds and validates plans. It does not
//! create disk images, download ISOs, start QEMU, or talk to a
//! guest agent. Seamless windows additionally require the guest
//! agent inside the VM (SPICE vdagent on Linux guests, SPICE guest
//! tools on Windows) — the plan lists that as an explicit step
//! instead of pretending the host side alone is seamless.

use crate::exec::shell_escape_posix;
use crate::vfio::{plan_passthrough, IommuGroup, PassthroughRequest, PciAddress};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestOs {
    Windows,
    Linux,
}

impl GuestOs {
    pub fn label(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }
    /// Guest-side component seamless mode needs.
    pub fn agent_name(self) -> &'static str {
        match self {
            Self::Windows => "SPICE guest tools (vdagent)",
            Self::Linux => "spice-vdagent",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkMode {
    Nat,
    HostOnly,
    Off,
}

/// How a shared folder reaches the guest. 9p is the default:
/// built into QEMU, works for Windows and Linux guests.
/// virtiofs is faster and preserves POSIX semantics better, but
/// needs a separate `virtiofsd` daemon per folder, shared guest
/// memory (memfd), and a Linux guest — Windows has no in-box
/// virtiofs driver, so validation rejects it there instead of
/// planning a share the guest cannot mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SharedFolderBackend {
    #[default]
    NineP,
    Virtiofs,
}

impl SharedFolderBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::NineP => "9p",
            Self::Virtiofs => "virtiofs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedFolder {
    pub host_path: PathBuf,
    /// Mount tag / guest-visible name, `[a-z0-9_-]+`.
    pub tag: String,
    pub read_only: bool,
    pub backend: SharedFolderBackend,
}

/// Looking Glass IVSHMEM surface for a VM: the shared-memory
/// file QEMU maps and the guest resolution it is sized for.
/// `None` in the spec plans no IVSHMEM device at all. Planning
/// the device is not a Looking Glass run: the file must be
/// prepared at the exact size first (`looking-glass prepare`),
/// the guest needs a passed-through GPU plus the Looking Glass
/// host service, and the host client is started separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookingGlassVm {
    pub shm_path: PathBuf,
    pub width: u32,
    pub height: u32,
}
/// UEFI firmware (OVMF) for the guest: read-only code pflash
/// plus a per-VM writable vars pflash. `None` in the spec plans
/// QEMU's default BIOS (SeaBIOS), which cannot install Windows
/// 11 (UEFI + Secure Boot + TPM 2.0 are its stated requirements).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareSpec {
    /// OVMF code image (e.g. `/usr/share/OVMF/OVMF_CODE_4M.fd`),
    /// planned read-only; never written by the guest.
    pub code_path: PathBuf,
    /// Per-VM vars image (boot entries, Secure Boot keys).
    /// Must be a private copy of the vars template, never the
    /// shared template itself: two VMs sharing one vars file
    /// corrupt each other's boot entries.
    pub vars_path: PathBuf,
    /// Secure Boot: plans SMM + the pflash secure property.
    /// Only meaningful with a Secure-Boot-capable OVMF build and
    /// enrolled keys in the vars image, which a plan cannot
    /// verify — validation says so instead of claiming it.
    pub secure_boot: bool,
}

#[derive(Clone, Debug)]
pub struct SeamlessVmSpec {
    pub name: String,
    pub guest: GuestOs,
    pub vcpus: u32,
    pub ram_mib: u32,
    pub disk_path: PathBuf,
    pub disk_gib: u32,
    pub shared_folders: Vec<SharedFolder>,
    pub seamless_windows: bool,
    pub shared_clipboard: bool,
    pub drag_and_drop: bool,
    pub network: NetworkMode,
    /// Optional SPICE server on a Unix socket instead of the
    /// local `spice-app` display, so an external SPICE client
    /// can attach. Unix-socket only by design: TCP would need a
    /// ticket, and a ticket must never be persisted in a saved
    /// spec. `None` plans no server surface.
    pub spice_socket: Option<PathBuf>,
    /// Request KVM acceleration; validation downgrades honestly
    /// when `/dev/kvm` is absent instead of failing the plan.
    pub want_kvm: bool,
    /// PCI devices to pass through via VFIO (empty = none).
    /// Planning re-validates the whole IOMMU group against
    /// probed groups; devices must be bound to `vfio-pci`
    /// (`vfio prepare`) before QEMU starts.
    pub vfio_devices: Vec<PciAddress>,
    /// Device marked `x-vga=on`; must be in `vfio_devices`.
    pub vfio_primary_gpu: Option<PciAddress>,
    /// Optional Looking Glass IVSHMEM device; `None` (the
    /// default) plans no shared-memory surface.
    pub looking_glass: Option<LookingGlassVm>,
    /// Host Unix socket for the Crabby guest-agent virtio-serial
    /// channel (`org.crabbyfiles.guest-agent.0`). `None` (the
    /// default) plans no guest-agent port at all: the channel is
    /// opt-in surface, and the guest-side agent binary is still
    /// owed, so a spec must ask for it explicitly.
    pub guest_agent_socket: Option<PathBuf>,
    /// Optional QMP monitor Unix socket. When set, the plan adds
    /// a `socket` chardev (`server=on,wait=off`) plus
    /// `-mon mode=control`, which is what `qmp exec` /
    /// `set-password` connect to. `None` plans no monitor at
    /// all — no socket is created by planning either way; QEMU
    /// creates it at start and removes it at exit.
    pub qmp_socket: Option<PathBuf>,
    /// Opt-in UEFI firmware; `None` plans no pflash surface.
    pub firmware: Option<FirmwareSpec>,
    /// Opt-in TPM 2.0 via a `swtpm` Unix socket the guest sees
    /// as a `tpm-tis` device. `None` plans no TPM surface. The
    /// socket is served by swtpm, not QEMU: the plan names the
    /// daemon step, and vm-run --execute refuses until a guarded
    /// swtpm supervisor exists (same honesty rule as virtiofsd
    /// before its supervisor landed).
    pub tpm_socket: Option<PathBuf>,
}

impl SeamlessVmSpec {
    pub fn windows_default(name: &str, disk_path: PathBuf) -> Self {
        Self {
            name: name.to_string(),
            guest: GuestOs::Windows,
            vcpus: 4,
            ram_mib: 8192,
            disk_path,
            disk_gib: 64,
            shared_folders: Vec::new(),
            seamless_windows: true,
            shared_clipboard: true,
            drag_and_drop: true,
            network: NetworkMode::Nat,
            spice_socket: None,
            want_kvm: true,
            vfio_devices: Vec::new(),
            vfio_primary_gpu: None,
            looking_glass: None,
            guest_agent_socket: None,
            qmp_socket: None,
            firmware: None,
            tpm_socket: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HostCaps {
    pub kvm_available: bool,
    pub host_ram_mib: u32,
    pub host_cpus: u32,
    pub qemu_present: bool,
    /// `virtiofsd` found (PATH or the usual libexec locations).
    /// Only virtiofs shared folders need it; 9p does not.
    pub virtiofsd_present: bool,
    /// `swtpm` found on PATH. Only a TPM socket in the spec
    /// needs it.
    pub swtpm_present: bool,
}

impl HostCaps {
    /// Real probe: `/dev/kvm` existence + CPU count. RAM is left 0
    /// (unknown) rather than guessed; validation skips the RAM
    /// check when it is 0. `qemu_present` comes from
    /// [`detect_qemu`] with the caller's PATH.
    pub fn probe(path_dirs: &[PathBuf]) -> Self {
        Self {
            kvm_available: std::path::Path::new("/dev/kvm").exists(),
            host_ram_mib: 0,
            host_cpus: std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(0),
            qemu_present: detect_qemu(path_dirs).is_some(),
            virtiofsd_present: detect_virtiofsd(path_dirs).is_some(),
            swtpm_present: detect_swtpm(path_dirs).is_some(),
        }
    }
}

/// First `qemu-system-*` on the given PATH dirs, x86_64 preferred.
pub fn detect_qemu(path_dirs: &[PathBuf]) -> Option<PathBuf> {
    for bin in [
        "qemu-system-x86_64",
        "qemu-system-aarch64",
        "qemu-system-i386",
    ] {
        for dir in path_dirs {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// `virtiofsd` on the given PATH dirs, or the libexec locations
/// distros install it to when it is not on PATH.
pub fn detect_virtiofsd(path_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in path_dirs {
        let cand = dir.join("virtiofsd");
        if cand.is_file() {
            return Some(cand);
        }
    }
    for cand in [
        "/usr/libexec/virtiofsd",
        "/usr/lib/qemu/virtiofsd",
        "/usr/lib/virtiofsd",
    ] {
        let cand = PathBuf::from(cand);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// `swtpm` on the given PATH dirs. Delegates to
/// [`crate::swtpm::detect_swtpm`] (absolute, executable) so VM
/// planning and the supervisor agree on what counts as present.
pub fn detect_swtpm(path_dirs: &[PathBuf]) -> Option<PathBuf> {
    crate::swtpm::detect_swtpm(path_dirs)
}

/// Socket a folder's virtiofsd listens on and QEMU connects to.
/// Tag-only (tags are validated `[a-z0-9_-]`, max 32) so the path
/// is argv-safe and unique per folder.
pub fn virtiofs_socket_path(tag: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/crabbyfiles-virtiofs-{tag}.sock"))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmValidation {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl VmValidation {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 32
        && tag
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Structural maxima for a spec, independent of host size: a
/// stored/relayed spec asking for more than this is corrupt or
/// hostile, not a big VM. (256 vCPUs, 1 TiB RAM, 64 TiB disk,
/// 16 shared folders — far above any desktop guest.)
pub const MAX_VCPUS: u32 = 256;
pub const MAX_RAM_MIB: u32 = 1024 * 1024;
pub const MAX_DISK_GIB: u32 = 64 * 1024;
pub const MAX_SHARED_FOLDERS: usize = 16;

/// Lexically normalized path components: `.` dropped, `..`
/// pops the previous component (clamped at the root for
/// absolute paths), doubled separators collapsed. A leading
/// `/` marker keeps absolute and relative spellings distinct.
/// This is spelling normalization only; symlink/hardlink
/// identity is [`same_existing_file`]'s job.
fn normalized_components(path: &std::path::Path) -> Vec<std::ffi::OsString> {
    use std::path::Component;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    // has_root, not is_absolute: a rooted Unix path (/etc)
    // parsed on a Windows host is still root-anchored, and
    // the sensitive-share checks key on this marker.
    if path.has_root() {
        parts.push(std::ffi::OsString::from("/"));
    }
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|last| last != "/" && last != "..") {
                    parts.pop();
                } else if !path.has_root() {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::Prefix(prefix) => parts.push(prefix.as_os_str().to_os_string()),
        }
    }
    parts
}

/// True when normalized `ancestor` equals or contains
/// normalized `descendant`, component-wise (`/vm` contains
/// `/vm/disk.qcow2`, never `/vm2/disk.qcow2`).
fn normalized_ancestor_or_equal(ancestor: &std::path::Path, descendant: &std::path::Path) -> bool {
    let anc = normalized_components(ancestor);
    let desc = normalized_components(descendant);
    desc.len() >= anc.len() && desc[..anc.len()] == anc[..]
}

/// True when both paths exist and are the same file by
/// device+inode, so hardlinks (different canonical paths, one
/// inode) and symlinked-parent aliases count as one file.
/// Canonical-path equality alone misses hardlinks.
fn same_existing_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => false,
        }
    }
}

/// Two spec paths collide when their normalized spellings are
/// equal (`/vm/sub/../disk` vs `/vm/disk`) or they already
/// exist as the same file (hardlink/symlink alias).
fn paths_collide(a: &std::path::Path, b: &std::path::Path) -> bool {
    normalized_components(a) == normalized_components(b) || same_existing_file(a, b)
}

/// Sensitive share *descendants* beyond the whole-root check
/// in [`sensitive_share_root`]: a writable share anywhere
/// under `/proc`, `/sys`, `/dev`, or `/root` hands the guest
/// kernel/device/root-owned files to modify, and a credential
/// directory (`.ssh`, `.gnupg`) must not be shared at any
/// depth, read-only included — the guest would read private
/// keys. Checked on the normalized spelling and, when the
/// path exists, its canonical form (a symlink into `/root`
/// or `~/.ssh` is the same exposure).
fn sensitive_share_descendant(path: &std::path::Path, read_only: bool) -> bool {
    fn check(components: &[std::ffi::OsString], read_only: bool) -> bool {
        let names: Vec<&str> = components.iter().filter_map(|c| c.to_str()).collect();
        if names.iter().any(|name| matches!(*name, ".ssh" | ".gnupg")) {
            return true;
        }
        !read_only
            && names.first() == Some(&"/")
            && names
                .get(1)
                .is_some_and(|first| matches!(*first, "proc" | "sys" | "dev" | "root"))
    }
    if check(&normalized_components(path), read_only) {
        return true;
    }
    match std::fs::canonicalize(path) {
        Ok(canonical) => check(&normalized_components(&canonical), read_only),
        Err(_) => false,
    }
}

/// Shell-escape a path for a printed operator step, so a
/// stored path containing `;`, `$(...)`, or backticks stays
/// one quoted argument when the step is pasted into a shell.
fn esc_step_path(path: &std::path::Path) -> String {
    shell_escape_posix(&path.to_string_lossy())
}

/// True when `path` names a sensitive host root that must never
/// be shared with a guest whole (`/`, `/etc`, a user home, kernel
/// filesystems, ...). The check runs on the lexically normalized
/// spelling (doubled slashes, `.` and `..` components collapsed,
/// so `//etc`, `/etc/.` and `/tmp/../etc` cannot spell past it)
/// and, when the path exists, on its canonical form too — QEMU's
/// 9p `-virtfs local,path=...` follows symlinks at runtime, so a
/// share symlinked to `/etc` or a home directory is the same
/// exposure as spelling it directly. Shared with the virtiofsd
/// daemon guard, which canonicalizes before calling.
pub(crate) fn sensitive_share_root(path: &std::path::Path) -> bool {
    fn normalized(shown: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for part in shown.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("/{}", parts.join("/"))
        }
    }
    fn is_sensitive(normalized: &str) -> bool {
        matches!(
            normalized,
            "" | "/home"
                | "/Users"
                | "/root"
                | "/etc"
                | "/private/etc"
                | "/usr"
                | "/var"
                | "/private/var"
                | "/proc"
                | "/sys"
                | "/dev"
                | "/boot"
                | "/private"
                | "/System"
                | "/Library"
        ) || ["/home/", "/Users/"].iter().any(|prefix| {
            normalized
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.contains('/'))
        })
    }
    if is_sensitive(&normalized(&path.to_string_lossy())) {
        return true;
    }
    match std::fs::canonicalize(path) {
        Ok(canonical) => is_sensitive(&normalized(&canonical.to_string_lossy())),
        Err(_) => false,
    }
}

/// Path rules for firmware/TPM paths that land inside a
/// comma-separated QEMU fragment (`file=...`, `path=...`) and in
/// printed steps: absolute, argv-safe, no whitespace/control
/// (step stays shell-unambiguous), no `..`, valid UTF-8, names
/// a file. Returns an error string, or None when acceptable.
fn firmware_path_problem(label: &str, path: &std::path::Path) -> Option<String> {
    let Some(shown) = path.to_str() else {
        return Some(format!("{label} path is not valid UTF-8"));
    };
    if !path.has_root() {
        return Some(format!("{label} path {shown:?} must be absolute"));
    }
    if shown
        .chars()
        .any(|c| c == ',' || c.is_whitespace() || c.is_control())
    {
        return Some(format!(
            "{label} path {shown:?} must not contain commas, whitespace, or control characters (argv safety)"
        ));
    }
    if shown.split('/').any(|part| part == "..") {
        return Some(format!("{label} path {shown:?} must not contain .."));
    }
    if shown.ends_with('/') || path.file_name().is_none() {
        return Some(format!("{label} path {shown:?} must name a file"));
    }
    None
}

#[cfg(unix)]
fn parent_access_warnings(label: &str, path: &std::path::Path, v: &mut VmValidation) {
    use std::os::unix::fs::PermissionsExt;
    let Some(parent) = path.parent() else { return };
    match std::fs::metadata(parent) {
        Ok(md) => {
            if md.permissions().mode() & 0o077 != 0 {
                v.warnings.push(format!(
                    "{label} parent {} is group/world accessible; the socket/file permissions are the only access control",
                    parent.display()
                ));
            }
        }
        Err(_) => v.warnings.push(format!(
            "{label} parent {} does not exist yet",
            parent.display()
        )),
    }
}
#[cfg(not(unix))]
fn parent_access_warnings(_label: &str, _path: &std::path::Path, _v: &mut VmValidation) {}

/// Error when an existing parent component of a socket path is
/// a symlink or a non-directory: QEMU/swtpm would bind the
/// socket in the link target, not where the spelled path says,
/// and the guest-agent bind and swtpm supervisor already refuse
/// the same shape at execute — a spec must not plan clean and
/// land elsewhere (or fail) at run. Missing components are not
/// an error here; the missing-parent warnings cover those.
/// macOS's canonical `/tmp`, `/var`, `/etc` links to
/// `/private/*` are exempt, matching the executor guards.
fn socket_parent_problem(label: &str, socket: &std::path::Path) -> Option<String> {
    let parent = socket.parent()?;
    for component in parent.ancestors() {
        if component.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(component) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let canonical_ok = matches!(component.to_str(), Some("/tmp" | "/var" | "/etc"))
                    && component.file_name().is_some_and(|name| {
                        std::fs::canonicalize(component)
                            .map(|c| c == std::path::Path::new("/private").join(name))
                            .unwrap_or(false)
                    });
                if !canonical_ok {
                    return Some(format!(
                        "{label} socket parent {} passes through symlinked component {}; \
                         the socket would bind in the link target — use a plain directory",
                        parent.display(),
                        component.display()
                    ));
                }
            }
            Ok(meta) if !meta.is_dir() => {
                return Some(format!(
                    "{label} socket parent {} passes through non-directory {}; \
                     the socket cannot bind there",
                    parent.display(),
                    component.display()
                ));
            }
            _ => {}
        }
    }
    None
}

/// Execute-time refusal for QEMU-bound socket paths (QMP,
/// SPICE) that already exist. Plan-time validation only warns,
/// but handing an occupied path to QEMU risks it unlinking and
/// replacing whatever sits there — a regular file is deleted, a
/// live VM's QMP socket is stolen. The swtpm supervisor and the
/// guest-agent bind already refuse an existing socket path and
/// never replace it; the sockets QEMU itself binds get the same
/// rule before spawn. The guest-agent socket is exempt: QEMU
/// connects to it (`server=off`), so it must already exist, and
/// the TPM socket is the swtpm supervisor's to refuse.
pub fn qemu_bound_socket_problems(spec: &SeamlessVmSpec) -> Vec<String> {
    let mut problems = Vec::new();
    for (label, socket) in [("QMP", &spec.qmp_socket), ("SPICE", &spec.spice_socket)] {
        if let Some(socket) = socket {
            if socket.symlink_metadata().is_ok() {
                problems.push(format!(
                    "{label} socket path {} already exists; refusing to let QEMU \
                     replace it — remove a stale socket first",
                    socket.display()
                ));
            }
        }
    }
    problems
}

pub fn validate_vm_spec(spec: &SeamlessVmSpec, host: &HostCaps) -> VmValidation {
    let mut v = VmValidation::default();
    if spec.name.trim().is_empty() {
        v.errors.push("VM name is empty".into());
    }
    if spec.vcpus == 0 {
        v.errors.push("vCPUs must be at least 1".into());
    }
    if spec.vcpus > MAX_VCPUS {
        v.errors.push(format!(
            "{} vCPUs exceeds the structural maximum of {MAX_VCPUS}",
            spec.vcpus
        ));
    }
    if spec.ram_mib > MAX_RAM_MIB {
        v.errors.push(format!(
            "guest RAM {} MiB exceeds the structural maximum of {MAX_RAM_MIB} MiB (1 TiB)",
            spec.ram_mib
        ));
    }
    if spec.disk_gib > MAX_DISK_GIB {
        v.errors.push(format!(
            "disk of {} GiB exceeds the structural maximum of {MAX_DISK_GIB} GiB (64 TiB)",
            spec.disk_gib
        ));
    }
    if spec.shared_folders.len() > MAX_SHARED_FOLDERS {
        v.errors.push(format!(
            "{} shared folders exceeds the structural maximum of {MAX_SHARED_FOLDERS}",
            spec.shared_folders.len()
        ));
    }
    if host.host_cpus > 0 && spec.vcpus > host.host_cpus {
        v.warnings.push(format!(
            "{} vCPUs on a {}-CPU host will oversubscribe",
            spec.vcpus, host.host_cpus
        ));
    }
    let min_ram = match spec.guest {
        GuestOs::Windows => 4096,
        GuestOs::Linux => 2048,
    };
    if spec.ram_mib < min_ram {
        v.errors.push(format!(
            "{} guest needs at least {min_ram} MiB RAM (spec: {} MiB)",
            spec.guest.label(),
            spec.ram_mib
        ));
    }
    if host.host_ram_mib > 0 && spec.ram_mib > host.host_ram_mib.saturating_sub(2048) {
        v.warnings
            .push("guest RAM leaves under 2 GiB for the host; expect swapping".into());
    }
    if spec.disk_gib < 16 {
        v.errors.push(format!(
            "disk of {} GiB is too small for a {} guest (min 16 GiB)",
            spec.disk_gib,
            spec.guest.label()
        ));
    }
    if spec.disk_path.as_os_str().is_empty() {
        v.errors.push("disk image path is empty".into());
    }
    if spec.name.contains(['\n', '\r', ',']) {
        v.errors
            .push("VM name must not contain commas or newlines (argv safety)".into());
    }
    match spec.disk_path.to_str() {
        None => v.errors.push("disk image path is not valid UTF-8".into()),
        Some(shown) => {
            if !spec.disk_path.has_root() {
                v.errors
                    .push(format!("disk image path {shown:?} must be absolute"));
            }
            if shown.contains(',') || shown.chars().any(|c| c.is_control()) {
                v.errors.push(
                    "disk image path must not contain commas or control                      characters (argv safety)"
                        .into(),
                );
            }
            if shown.ends_with('/') || spec.disk_path.file_name().is_none() {
                v.errors
                    .push(format!("disk image path {shown:?} must name a file"));
            }
        }
    }
    if let Some(socket) = &spec.guest_agent_socket {
        // Same rules as the standalone channel plan
        // (virtio_serial.rs): the path lands in a QEMU chardev
        // fragment and must fit sun_path.
        if socket.to_str().is_none() {
            v.errors
                .push("guest-agent socket path is not valid UTF-8".into());
        }
        let s = socket.to_string_lossy();
        if !socket.has_root() {
            v.errors
                .push(format!("guest-agent socket path {s} must be absolute"));
        }
        if s.contains(',') || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            v.errors.push(format!(
                "guest-agent socket path {s:?} contains a comma, whitespace, or \
                 control character (argv safety)"
            ));
        }
        if s.len() > 107 {
            v.errors.push(format!(
                "guest-agent socket path is {} bytes; sun_path allows at most 107",
                s.len()
            ));
        }
        // Path::file_name normalizes a trailing slash away
        // ("/run/user/1000/" -> "1000"), so reject it explicitly:
        // the socket path must name the file itself.
        if socket.file_name().is_none() || s.ends_with('/') {
            v.errors.push(format!(
                "guest-agent socket path {s} must name a socket file, not a directory"
            ));
        }
        if socket.exists() {
            v.warnings.push(format!(
                "a file already exists at the guest-agent socket path {s}; \
                 QEMU creates the listening socket there, so remove a stale \
                 socket before launch"
            ));
        }
        if let Some(e) = socket_parent_problem("guest-agent", socket) {
            v.errors.push(e);
        }
    }
    if let Some(socket) = &spec.qmp_socket {
        // Non-UTF-8 would be lossily mangled by display() in
        // both the length check and the emitted chardev argv:
        // QEMU would bind a different path than the spec holds
        // (Remy, #396). Refuse it outright.
        if socket.to_str().is_none() {
            v.errors.push("QMP socket path must be valid UTF-8".into());
        }
        let shown = socket.display().to_string();
        if shown.ends_with('/') {
            v.errors.push(format!(
                "QMP socket path {shown:?} must name a socket file, not a directory"
            ));
        }
        if !socket.has_root() {
            v.errors
                .push(format!("QMP socket path {shown:?} must be absolute"));
        }
        if shown.contains([',', '\n', '\r']) || shown.chars().any(|c| c.is_control()) {
            v.errors.push(
                "QMP socket path must not contain commas, newlines, or control \
                 characters (argv safety)"
                    .into(),
            );
        }
        // sun_path is 108 bytes including the NUL on Linux; a
        // longer path fails at QEMU start with an opaque error,
        // so refuse it at plan time instead.
        if shown.len() > 107 {
            v.errors.push(format!(
                "QMP socket path is {} bytes; Unix socket paths are limited \
                 to 107 bytes",
                shown.len()
            ));
        }
        if socket.file_name().is_none() {
            v.errors
                .push(format!("QMP socket path {shown:?} must name a socket file"));
        }
        // QMP has no authentication: anyone who can connect to
        // the socket owns the VM (quit, snapshots, set-password).
        // Warn when the parent directory is group/world
        // accessible (e.g. /tmp) or missing, and when something
        // already sits at the path (Remy, #396).
        if let Some(parent) = socket.parent() {
            match std::fs::metadata(parent) {
                Err(_) => v.warnings.push(format!(
                    "QMP socket parent {} does not exist; QEMU cannot create \
                     the socket until it does",
                    parent.display()
                )),
                Ok(meta) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if meta.permissions().mode() & 0o077 != 0 {
                            v.warnings.push(format!(
                                "QMP socket parent {} is group/world accessible; \
                                 QMP has no authentication, so any local user who \
                                 can reach the socket controls the VM — prefer a \
                                 private runtime dir (e.g. /run/user/$UID)",
                                parent.display()
                            ));
                        }
                    }
                }
            }
        }
        if socket.symlink_metadata().is_ok() {
            v.warnings.push(format!(
                "a file already exists at the QMP socket path {shown}; QEMU \
                 may fail to bind or replace it — remove a stale socket first"
            ));
        }
        if let Some(e) = socket_parent_problem("QMP", socket) {
            v.errors.push(e);
        }
    }
    let mut tags: Vec<&str> = Vec::new();
    for folder in &spec.shared_folders {
        // No host filesystem by default, and never a whole
        // sensitive root: a compromised guest must not reach `/`,
        // `/etc`, another user's home, or kernel filesystems just
        // because a share was added carelessly.
        let p = folder.host_path.as_path();
        let shown = p.display().to_string();
        if !p.has_root() {
            v.errors.push(format!(
                "shared folder {:?} path {shown:?} must be absolute",
                folder.tag
            ));
        }
        if p.to_str().is_none() {
            v.errors.push(format!(
                "shared folder {:?} path is not valid UTF-8",
                folder.tag
            ));
        }
        if shown.contains(',') || shown.chars().any(|c| c.is_control()) {
            v.errors.push(format!(
                "shared folder {:?} path must not contain commas or control \
                 characters (argv safety)",
                folder.tag
            ));
        }
        if sensitive_share_descendant(p, folder.read_only) {
            v.errors.push(format!(
                "shared folder {:?} path {shown:?} is inside a sensitive host \
                 tree (writable shares under /proc, /sys, /dev, or /root, and \
                 .ssh/.gnupg credential directories at any access level, are \
                 never shared with a guest)",
                folder.tag
            ));
        }
        if sensitive_share_root(p) {
            v.errors.push(format!(
                "shared folder {:?} path {shown:?} is a sensitive host root; \
                 share a specific subdirectory instead",
                folder.tag
            ));
        }
        if !valid_tag(&folder.tag) {
            v.errors.push(format!(
                "shared-folder tag {:?} must be [a-z0-9_-], max 32 chars",
                folder.tag
            ));
        }
        if tags.contains(&folder.tag.as_str()) {
            v.errors
                .push(format!("duplicate shared-folder tag {:?}", folder.tag));
        }
        tags.push(&folder.tag);
        if !folder.read_only {
            v.warnings.push(format!(
                "shared folder {:?} is writable from the guest; \
                 a compromised guest can modify host files there",
                folder.tag
            ));
        }
        if folder.backend == SharedFolderBackend::Virtiofs {
            if spec.guest == GuestOs::Windows {
                v.errors.push(format!(
                    "shared folder {:?} uses virtiofs, which a Windows guest \
                     cannot mount (no in-box driver); use 9p for Windows guests",
                    folder.tag
                ));
            }
            if !host.virtiofsd_present {
                v.warnings.push(format!(
                    "shared folder {:?} uses virtiofs but virtiofsd was not \
                     found on PATH or in libexec; the daemon cannot start \
                     until it is installed",
                    folder.tag
                ));
            }
        }
    }
    if spec.vfio_devices.len() > 16 {
        v.errors.push(format!(
            "{} VFIO devices requested (max 16)",
            spec.vfio_devices.len()
        ));
    }
    let mut seen_vfio: Vec<PciAddress> = Vec::new();
    for addr in &spec.vfio_devices {
        if seen_vfio.contains(addr) {
            v.errors.push(format!("VFIO device {addr} requested twice"));
        }
        seen_vfio.push(*addr);
    }
    if let Some(primary) = spec.vfio_primary_gpu {
        if !spec.vfio_devices.contains(&primary) {
            v.errors.push(format!(
                "VFIO primary GPU {primary} is not in the passthrough device list"
            ));
        }
    }
    if !spec.vfio_devices.is_empty() && !spec.want_kvm {
        v.errors.push(
            "VFIO passthrough needs KVM; --no-kvm (software emulation) cannot pass devices through"
                .into(),
        );
    }
    if let Some(socket) = &spec.spice_socket {
        match socket.to_str() {
            None => v
                .errors
                .push("SPICE socket path is not valid UTF-8 (argv safety)".into()),
            Some(s) => {
                if !socket.has_root() {
                    v.errors
                        .push(format!("SPICE socket path {s:?} must be absolute"));
                }
                if s.contains(',') || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    v.errors.push(format!(
                        "SPICE socket path {s:?} contains a comma, whitespace, or \
                         control character (argv safety)"
                    ));
                }
                if s.len() > 107 {
                    v.errors.push(format!(
                        "SPICE socket path is {} bytes; sun_path allows at most 107",
                        s.len()
                    ));
                }
                if s.ends_with('/') || socket.file_name().is_none() {
                    v.errors.push(format!(
                        "SPICE socket path {s:?} must name a socket file, not a directory"
                    ));
                }
                if s.split('/').any(|part| part == "..") {
                    v.errors.push(format!(
                        "SPICE socket path {s:?} must not contain .. components"
                    ));
                }
                match socket.parent() {
                    Some(parent) if !parent.exists() => v.warnings.push(format!(
                        "SPICE socket parent {} does not exist yet; QEMU will fail \
                         to bind until it is created",
                        parent.display()
                    )),
                    Some(parent) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            if let Ok(meta) = std::fs::metadata(parent) {
                                if meta.permissions().mode() & 0o077 != 0 {
                                    v.warnings.push(format!(
                                        "SPICE socket parent {} is group/world-accessible; \
                                         socket file permissions are the only access \
                                         control (no ticket on a unix socket)",
                                        parent.display()
                                    ));
                                }
                            }
                        }
                    }
                    None => {}
                }
                if socket.exists() {
                    v.warnings.push(
                        "a file already exists at the SPICE socket path; QEMU may \
                         refuse to bind over a stale socket"
                            .into(),
                    );
                }
                if let Some(e) = socket_parent_problem("SPICE", socket) {
                    v.errors.push(e);
                }
            }
        }
    }
    if let Some(fw) = &spec.firmware {
        if let Some(e) = firmware_path_problem("firmware code", &fw.code_path) {
            v.errors.push(e);
        }
        if let Some(e) = firmware_path_problem("firmware vars", &fw.vars_path) {
            v.errors.push(e);
        }
        // String equality plus canonical equality when both exist, so a
        // symlinked/hardlinked vars image pointing at the code image (or
        // the shared template) is refused too.
        // Normalized spelling, canonical form, and device+inode:
        // a vars image hardlinked to the code image has a
        // different canonical path but is the same file.
        let same_file = paths_collide(&fw.code_path, &fw.vars_path);
        if same_file {
            v.errors.push(
                "firmware code and vars must be different files; the vars image is writable per-VM state"
                    .into(),
            );
        }
        if !fw.code_path.exists() {
            v.warnings.push(format!(
                "firmware code {} not found; install OVMF (edk2-ovmf) before running",
                fw.code_path.display()
            ));
        }
        if !fw.vars_path.exists() {
            v.warnings.push(format!(
                "firmware vars {} does not exist yet; copy the OVMF vars template there (never share one vars file between VMs)",
                fw.vars_path.display()
            ));
        }
        if fw.secure_boot {
            v.warnings.push(
                "Secure Boot planned (SMM + pflash secure property), but a plan cannot verify the OVMF build is Secure-Boot-capable or that keys are enrolled in the vars image"
                    .into(),
            );
        }
    }
    if let Some(socket) = &spec.tpm_socket {
        if let Some(e) = firmware_path_problem("TPM socket", socket) {
            v.errors.push(e);
        }
        if socket.to_string_lossy().len() > 107 {
            v.errors.push(format!(
                "TPM socket path {:?} exceeds the 107-byte sun_path limit",
                socket.display().to_string()
            ));
        }
        parent_access_warnings("TPM socket", socket, &mut v);
        if let Some(e) = socket_parent_problem("TPM", socket) {
            v.errors.push(e);
        }
        if socket.exists() {
            v.warnings.push(format!(
                "TPM socket {} already exists; a stale socket or a running swtpm would collide",
                socket.display()
            ));
        }
        if !host.swtpm_present {
            v.warnings.push(
                "TPM socket planned but swtpm was not found on PATH; the guest TPM cannot start until it is installed"
                    .into(),
            );
        }
    }
    if spec.guest == GuestOs::Windows && (spec.firmware.is_none() || spec.tpm_socket.is_none()) {
        let missing = match (spec.firmware.is_none(), spec.tpm_socket.is_none()) {
            (true, true) => "no UEFI firmware or TPM",
            (true, false) => "no UEFI firmware",
            _ => "no TPM",
        };
        v.warnings.push(format!(
            "{missing} planned: Windows 11 setup requires UEFI, Secure Boot, and TPM 2.0 (Windows 10 does not)"
        ));
    }
    if spec.want_kvm && !host.kvm_available {
        v.warnings.push(
            "KVM not available (/dev/kvm missing): plan falls back to \
             software emulation, which is far too slow for a desktop guest"
                .into(),
        );
    }
    if !host.qemu_present {
        v.warnings.push(
            "qemu-system-* not found on PATH; plan cannot run until QEMU is installed".into(),
        );
    }
    if let Some(lg) = &spec.looking_glass {
        // Same bounds/path rules as `looking_glass::plan_looking_glass`:
        // the size is derived from the resolution, so an out-of-range
        // resolution or an argv-unsafe path must refuse here rather
        // than plan a device QEMU would reject or misparse.
        if !(640..=7680).contains(&lg.width) {
            v.errors.push(format!(
                "Looking Glass width {} outside 640..=7680",
                lg.width
            ));
        }
        if !(480..=4320).contains(&lg.height) {
            v.errors.push(format!(
                "Looking Glass height {} outside 480..=4320",
                lg.height
            ));
        }
        let shown = lg.shm_path.display().to_string();
        if !lg.shm_path.has_root() {
            v.errors
                .push(format!("Looking Glass shm path {shown} is not absolute"));
        }
        if shown.contains(',') || shown.chars().any(|c| c.is_control() || c.is_whitespace()) {
            v.errors.push(
                "Looking Glass shm path must not contain commas, whitespace, or \
                 control characters (argv safety; printed prepare step must \
                 stay shell-unambiguous)"
                    .into(),
            );
        }
        if lg.shm_path.to_str().is_none() {
            v.errors
                .push("Looking Glass shm path must be valid UTF-8".into());
        }
        if shown.ends_with('/') {
            v.errors.push(format!(
                "Looking Glass shm path {shown} names a directory, not a file"
            ));
        }
        if lg
            .shm_path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            v.errors.push(format!(
                "Looking Glass shm path {shown} must not contain .. components"
            ));
        }
        if lg.shm_path.file_name().is_none() {
            v.errors
                .push(format!("Looking Glass shm path {shown} names no file"));
        }
        if !lg.shm_path.starts_with("/dev/shm") {
            v.warnings.push(format!(
                "Looking Glass shm path {shown} is not under /dev/shm; \
                 off tmpfs the framebuffer copy hits disk"
            ));
        }
        v.warnings.push(
            "Looking Glass needs a passed-through GPU and the host service \
             inside the guest; planning the IVSHMEM device alone does not \
             make frames flow"
                .into(),
        );
    }
    // Cross-field collisions: every per-VM file/socket the plan
    // hands QEMU or a daemon must be a distinct path (normalized
    // spelling and, when they exist, device+inode). Two seams
    // on one path means QEMU binds over the disk, the vars
    // image doubles as a socket, and so on.
    let mut unique_paths: Vec<(&str, &std::path::Path)> =
        vec![("disk image", spec.disk_path.as_path())];
    if let Some(fw) = &spec.firmware {
        unique_paths.push(("firmware code", fw.code_path.as_path()));
        unique_paths.push(("firmware vars", fw.vars_path.as_path()));
    }
    if let Some(socket) = &spec.qmp_socket {
        unique_paths.push(("QMP socket", socket.as_path()));
    }
    if let Some(socket) = &spec.spice_socket {
        unique_paths.push(("SPICE socket", socket.as_path()));
    }
    if let Some(socket) = &spec.guest_agent_socket {
        unique_paths.push(("guest-agent socket", socket.as_path()));
    }
    if let Some(socket) = &spec.tpm_socket {
        unique_paths.push(("TPM socket", socket.as_path()));
    }
    if let Some(lg) = &spec.looking_glass {
        unique_paths.push(("Looking Glass shm", lg.shm_path.as_path()));
    }
    for (i, (label_a, path_a)) in unique_paths.iter().enumerate() {
        for (label_b, path_b) in &unique_paths[i + 1..] {
            // Code/vars already got their specific error above.
            if (*label_a, *label_b) == ("firmware code", "firmware vars") {
                continue;
            }
            if paths_collide(path_a, path_b) {
                v.errors.push(format!(
                    "{label_a} path {} collides with {label_b} path {}; \
                     per-VM files and sockets must be distinct paths",
                    path_a.display(),
                    path_b.display()
                ));
            }
        }
    }
    // A shared folder must not contain (or be) the disk, vars,
    // code, sockets, or shm file: the guest would reach the
    // VM's own image/state through the share. Canonical form
    // of an existing share is checked too, so a symlinked
    // share root cannot spell past the containment.
    for folder in &spec.shared_folders {
        let share_canonical = std::fs::canonicalize(&folder.host_path).ok();
        for (label, path) in &unique_paths {
            let contained = normalized_ancestor_or_equal(&folder.host_path, path)
                || share_canonical.as_deref().is_some_and(|canonical| {
                    normalized_ancestor_or_equal(canonical, path)
                        || std::fs::canonicalize(path)
                            .is_ok_and(|target| normalized_ancestor_or_equal(canonical, &target))
                });
            if contained {
                v.errors.push(format!(
                    "shared folder {:?} path {} contains the {label} path {}; \
                     the guest must not reach the VM's own files through a share",
                    folder.tag,
                    folder.host_path.display(),
                    path.display()
                ));
            }
        }
    }
    // Nested/overlapping shares with mixed access: a read-only
    // share inside a writable one (or vice versa) makes the
    // effective access whichever mount the guest uses, so the
    // ro promise would be false.
    for (i, a) in spec.shared_folders.iter().enumerate() {
        for b in &spec.shared_folders[i + 1..] {
            if a.read_only != b.read_only
                && (normalized_ancestor_or_equal(&a.host_path, &b.host_path)
                    || normalized_ancestor_or_equal(&b.host_path, &a.host_path))
            {
                v.errors.push(format!(
                    "shared folders {:?} ({}) and {:?} ({}) overlap with mixed \
                     read-only/read-write access; nested shares must agree on \
                     access or not overlap",
                    a.tag,
                    if a.read_only { "ro" } else { "rw" },
                    b.tag,
                    if b.read_only { "ro" } else { "rw" },
                ));
            }
        }
    }
    if spec.seamless_windows && !spec.shared_clipboard {
        v.warnings.push(
            "seamless windows without shared clipboard feels broken; \
             both ride the same guest-agent channel"
                .into(),
        );
    }
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmPlan {
    pub argv: Vec<String>,
    /// Daemon argv lines that must be running before QEMU starts
    /// (one `virtiofsd` per virtiofs shared folder; empty for
    /// 9p-only specs). Spawned only by the guarded supervisor in
    /// [`crate::daemon`] on an explicit execute.
    pub daemons: Vec<Vec<String>>,
    /// Ordered bring-up steps, including the guest-side ones a
    /// host-only plan cannot do for the user.
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub kvm: bool,
}

/// Build the QEMU argv (dry run). SPICE display + vdagent channel
/// is the seamless substrate: per-window integration, clipboard,
/// and drag-and-drop all arrive over `com.redhat.spice.0`.
/// Shared folders default to 9p; a folder may opt into virtiofs
/// (Linux guests only), which adds a memfd shared-memory backend,
/// a `vhost-user-fs-pci` device per folder, and a planned
/// `virtiofsd` daemon argv in [`VmPlan::daemons`].
pub fn build_vm_plan(
    spec: &SeamlessVmSpec,
    host: &HostCaps,
    qemu_binary: &str,
) -> Result<VmPlan, VmValidation> {
    build_vm_plan_with_iommu(spec, host, qemu_binary, &[])
}

/// [`build_vm_plan`] with probed IOMMU groups. Required when the
/// spec requests VFIO devices: the whole-group / boot-VGA rules
/// can only be checked against the real groups, so a passthrough
/// spec planned without groups is refused rather than planned
/// unverified.
pub fn build_vm_plan_with_iommu(
    spec: &SeamlessVmSpec,
    host: &HostCaps,
    qemu_binary: &str,
    iommu_groups: &[IommuGroup],
) -> Result<VmPlan, VmValidation> {
    let validation = validate_vm_spec(spec, host);
    if !validation.is_ok() {
        return Err(validation);
    }
    let kvm = spec.want_kvm && host.kvm_available;
    let mut argv: Vec<String> = vec![
        qemu_binary.to_string(),
        "-name".into(),
        spec.name.clone(),
        "-machine".into(),
        format!(
            "q35,accel={}{}",
            if kvm { "kvm" } else { "tcg" },
            // Secure Boot needs SMM so the guest cannot rewrite
            // the pflash vars it is supposed to be checked by.
            if spec.firmware.as_ref().is_some_and(|fw| fw.secure_boot) {
                ",smm=on"
            } else {
                ""
            }
        ),
        "-cpu".into(),
        if kvm { "host".into() } else { "qemu64".into() },
        "-smp".into(),
        spec.vcpus.to_string(),
        "-m".into(),
        spec.ram_mib.to_string(),
        "-drive".into(),
        format!("file={},format=qcow2,if=virtio", spec.disk_path.display()),
        "-vga".into(),
        "qxl".into(),
    ];
    // Default console is the local spice-app window. With a
    // SPICE socket in the spec, QEMU instead serves SPICE on
    // that Unix socket for an external client; ticketing is
    // disabled because socket permissions are the access
    // control (a ticket is never persisted in a spec).
    match &spec.spice_socket {
        Some(socket) => {
            argv.push("-display".into());
            argv.push("none".into());
            argv.push("-spice".into());
            argv.push(format!(
                "unix=on,addr={},disable-ticketing=on,image-compression=auto_glz",
                socket.display()
            ));
        }
        None => {
            argv.push("-display".into());
            argv.push("spice-app".into());
        }
    }
    // The vdagent channel is the seamless/clipboard/drag substrate:
    // when all three are off in the spec, do not plan the channel at
    // all — a disabled toggle must remove the surface, not just
    // relabel it in the steps text. The SPICE display itself stays
    // (it is the VM's console window, not an integration channel).
    if let Some(fw) = &spec.firmware {
        if fw.secure_boot {
            argv.push("-global".into());
            argv.push("driver=cfi.pflash01,property=secure,value=on".into());
        }
        argv.push("-drive".into());
        argv.push(format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            fw.code_path.display()
        ));
        argv.push("-drive".into());
        argv.push(format!(
            "if=pflash,format=raw,unit=1,file={}",
            fw.vars_path.display()
        ));
    }
    if let Some(socket) = &spec.tpm_socket {
        argv.push("-chardev".into());
        argv.push(format!("socket,id=chrtpm,path={}", socket.display()));
        argv.push("-tpmdev".into());
        argv.push("emulator,id=tpm0,chardev=chrtpm".into());
        argv.push("-device".into());
        argv.push("tpm-tis,tpmdev=tpm0".into());
    }
    let vdagent_channel = spec.seamless_windows || spec.shared_clipboard || spec.drag_and_drop;
    let mut warnings = validation.warnings.clone();
    if vdagent_channel || spec.guest_agent_socket.is_some() {
        // One virtio-serial bus carries both ports; planning a
        // second controller for the guest-agent port would be a
        // needless extra PCI device.
        argv.push("-device".into());
        argv.push("virtio-serial-pci".into());
    }
    if vdagent_channel {
        argv.push("-chardev".into());
        argv.push("spicevmc,id=vdagent,name=vdagent".into());
        argv.push("-device".into());
        argv.push("virtserialport,chardev=vdagent,name=com.redhat.spice.0".into());
        if !spec.shared_clipboard || !spec.drag_and_drop {
            // The channel stays for the enabled features (seamless
            // windows / dynamic resolution ride it too), and QEMU
            // offers no per-feature switch on the vdagent chardev:
            // clipboard/drag refusal is then a guest-agent/client
            // policy matter, which must be said out loud.
            warnings.push(
                "vdagent channel is planned for the enabled seamless features; \
                 disabled clipboard/drag-and-drop are enforced by guest-agent \
                 and SPICE-client policy, not by removing the channel"
                    .into(),
            );
        }
    }
    if let Some(socket) = &spec.guest_agent_socket {
        // server=off: QEMU connects as client to the socket the
        // host validator (`guest-agent serve`) binds at 0600;
        // server=on would collide with that bind on the same
        // path (Remy cross-review, #399). Start the listener
        // before QEMU. Unix socket only: a TCP chardev would
        // expose the channel to the network.
        argv.push("-chardev".into());
        argv.push(format!(
            "socket,id=crabby-agent,path={},server=off",
            socket.display()
        ));
        argv.push("-device".into());
        argv.push(format!(
            "virtserialport,chardev=crabby-agent,name={}",
            crate::virtio_serial::GUEST_AGENT_PORT_NAME
        ));
    }
    if let Some(socket) = &spec.qmp_socket {
        // QMP monitor over a Unix socket: this is the endpoint
        // `qmp exec` / `set-password` connect to. server=on,
        // wait=off so QEMU starts without a client attached;
        // the socket file is created by QEMU at start (its
        // parent directory must exist) and removed at exit.
        // Filesystem permissions on the socket are the access
        // control — QMP has no authentication of its own.
        argv.push("-chardev".into());
        argv.push(format!(
            "socket,id=qmp,path={},server=on,wait=off",
            socket.display()
        ));
        argv.push("-mon".into());
        argv.push("chardev=qmp,mode=control".into());
    }
    match spec.network {
        NetworkMode::Nat => {
            argv.push("-netdev".into());
            argv.push("user,id=net0".into());
            argv.push("-device".into());
            argv.push("virtio-net-pci,netdev=net0".into());
        }
        NetworkMode::HostOnly => {
            argv.push("-netdev".into());
            // Loopback only: a bare "listen=:0" would bind
            // every host interface, exposing the guest's raw
            // Ethernet segment to the LAN. Port 0 keeps the
            // ephemeral-port behavior; see vm_network for the
            // honest limits of this mode.
            argv.push("socket,id=net0,listen=127.0.0.1:0".into());
            argv.push("-device".into());
            argv.push("virtio-net-pci,netdev=net0".into());
        }
        NetworkMode::Off => {
            argv.push("-nic".into());
            argv.push("none".into());
        }
    }
    let virtiofs_folders: Vec<&SharedFolder> = spec
        .shared_folders
        .iter()
        .filter(|f| f.backend == SharedFolderBackend::Virtiofs)
        .collect();
    if !virtiofs_folders.is_empty() {
        // vhost-user-fs shares guest RAM with the daemon; without
        // a shared memfd backend QEMU refuses the device.
        argv.push("-object".into());
        argv.push(format!(
            "memory-backend-memfd,id=mem,size={}M,share=on",
            spec.ram_mib
        ));
        argv.push("-numa".into());
        argv.push("node,memdev=mem".into());
    }
    let mut daemons: Vec<Vec<String>> = Vec::new();
    for folder in &spec.shared_folders {
        match folder.backend {
            SharedFolderBackend::NineP => {
                argv.push("-virtfs".into());
                argv.push(format!(
                    "local,path={},mount_tag={},security_model=mapped-xattr{}",
                    folder.host_path.display(),
                    folder.tag,
                    if folder.read_only { ",readonly=on" } else { "" }
                ));
            }
            SharedFolderBackend::Virtiofs => {
                let socket = virtiofs_socket_path(&folder.tag);
                argv.push("-chardev".into());
                argv.push(format!(
                    "socket,id=virtiofs-{},path={}",
                    folder.tag,
                    socket.display()
                ));
                argv.push("-device".into());
                argv.push(format!(
                    "vhost-user-fs-pci,queue-size=1024,chardev=virtiofs-{},tag={}",
                    folder.tag, folder.tag
                ));
                let mut daemon = vec![
                    "virtiofsd".to_string(),
                    format!("--socket-path={}", socket.display()),
                    format!("--shared-dir={}", folder.host_path.display()),
                    "--cache=auto".to_string(),
                ];
                if folder.read_only {
                    daemon.push("--readonly".into());
                }
                daemons.push(daemon);
            }
        }
    }

    let mut vfio_steps: Vec<String> = Vec::new();
    if !spec.vfio_devices.is_empty() {
        if !kvm {
            let mut v = validation.clone();
            v.errors.push(
                "VFIO passthrough needs KVM, but /dev/kvm is unavailable on this host".into(),
            );
            return Err(v);
        }
        let request = PassthroughRequest {
            devices: spec.vfio_devices.clone(),
            primary_gpu: spec.vfio_primary_gpu,
            romfiles: Default::default(),
        };
        match plan_passthrough(&request, iommu_groups) {
            Ok(passthrough) => {
                argv.extend(passthrough.qemu_args.iter().cloned());
                warnings.extend(passthrough.warnings.iter().cloned());
                let addrs: Vec<String> = spec.vfio_devices.iter().map(|a| a.to_string()).collect();
                vfio_steps.push(format!(
                    "VFIO passthrough for {}: bind the devices to vfio-pci first \
                     (crabby-compat vfio prepare {} --state FILE --execute), and \
                     restore the host drivers after the VM exits \
                     (crabby-compat vfio restore --state FILE --execute); \
                     vm-run --execute refuses while a device is not on vfio-pci",
                    addrs.join(", "),
                    addrs.join(" ")
                ));
            }
            Err(errors) => {
                let mut v = validation.clone();
                v.errors.extend(errors);
                return Err(v);
            }
        }
    }
    if let Some(lg) = &spec.looking_glass {
        // Same fragments `looking_glass::plan_looking_glass` emits
        // standalone, sized from the spec resolution so the device
        // and the prepared file cannot disagree.
        let size = crate::looking_glass::shm_size_mib(lg.width, lg.height);
        argv.push("-object".into());
        argv.push(format!(
            "memory-backend-file,id=ivshmem,share=on,mem-path={},size={size}M",
            lg.shm_path.display()
        ));
        argv.push("-device".into());
        argv.push("ivshmem-plain,memdev=ivshmem,bus=pcie.0".into());
    }

    let mut steps = vec![
        format!(
            "Create the disk image if missing: qemu-img create -f qcow2 {} {}G (not run by Crabby)",
            esc_step_path(&spec.disk_path),
            spec.disk_gib
        ),
        if vdagent_channel {
            format!(
                "Install {} inside the {} guest; seamless windows, clipboard, and \
                 drag-and-drop stay unavailable until the agent connects",
                spec.guest.agent_name(),
                spec.guest.label()
            )
        } else {
            "Seamless windows, shared clipboard, and drag-and-drop are all \
             disabled in spec; no vdagent channel is planned, so the guest \
             agent has no host integration surface"
                .into()
        },
    ];
    if let Some(socket) = &spec.spice_socket {
        steps.push(format!(
            "Connect a SPICE client to unix socket {} (QEMU creates it; \
             keep its parent directory owner-only, there is no ticket)",
            esc_step_path(socket)
        ));
    }
    if let Some(socket) = &spec.guest_agent_socket {
        steps.push(format!(
            "Guest-agent channel planned on {} ({}); start the host \
             listener BEFORE QEMU with: crabby-compat guest-agent \
             serve {} (it binds the socket; QEMU connects as \
             client) — the \
             guest-side agent binary is still owed, so no live session \
             is claimed",
            esc_step_path(socket),
            crate::virtio_serial::GUEST_AGENT_PORT_NAME,
            esc_step_path(socket)
        ));
        steps.push(match spec.guest {
            GuestOs::Linux => format!(
                "In the Linux guest the port appears as \
                 /dev/virtio-ports/{}",
                crate::virtio_serial::GUEST_AGENT_PORT_NAME
            ),
            GuestOs::Windows => "In the Windows guest install the virtio-win \
                 serial driver (vioser); the port appears as a COM device \
                 whose friendly name carries the port name"
                .into(),
        });
    }
    for folder in &spec.shared_folders {
        match folder.backend {
            SharedFolderBackend::NineP => steps.push(format!(
                "Shared folder {:?} via 9p; mount in the guest with tag {:?}",
                folder.tag, folder.tag
            )),
            SharedFolderBackend::Virtiofs => steps.push(format!(
                "Shared folder {:?} via virtiofs: vm-run --execute starts its \
                 virtiofsd daemon before QEMU; mount in the Linux \
                 guest: mount -t virtiofs {} {}",
                folder.tag,
                shell_escape_posix(&folder.tag),
                shell_escape_posix(&format!("/mnt/{}", folder.tag))
            )),
        }
    }
    let clipboard = ClipboardPolicy::from_spec(spec);
    steps.push(if clipboard.enabled {
        format!(
            "Shared clipboard via guest agent, both directions, capped at {} bytes by policy",
            clipboard.max_bytes
        )
    } else if vdagent_channel {
        "Shared clipboard disabled in spec; the vdagent channel is planned \
         for other seamless features, so the guest agent and SPICE client \
         must not sync it"
            .into()
    } else {
        "Shared clipboard disabled in spec and no vdagent channel is planned".into()
    });
    steps.push(if spec.drag_and_drop {
        "Drag-and-drop via guest agent; files land in the guest only on explicit drop".into()
    } else if vdagent_channel {
        "Drag-and-drop disabled in spec; the vdagent channel is planned for \
         other seamless features, so the guest agent must refuse drops"
            .into()
    } else {
        "Drag-and-drop disabled in spec and no vdagent channel is planned".into()
    });
    steps.extend(vfio_steps);
    if let Some(lg) = &spec.looking_glass {
        let size = crate::looking_glass::shm_size_mib(lg.width, lg.height);
        steps.push(format!(
            "Looking Glass: prepare {} at exactly {size} MiB before starting \
             (looking-glass prepare --width {} --height {} --shm {} --execute), \
             run the Looking Glass host service in the guest on a passed-through \
             GPU, and start the host client separately; Crabby spawns neither",
            esc_step_path(&lg.shm_path),
            lg.width,
            lg.height,
            esc_step_path(&lg.shm_path)
        ));
    }
    if spec.shared_folders.is_empty() {
        steps.push("No shared folders: guest has no host filesystem access by default".into());
    }
    if let Some(socket) = &spec.qmp_socket {
        steps.push(format!(
            "QMP monitor socket at {} (created by QEMU at start, parent \
             directory must exist); qmp exec/set-password connect there — \
             socket file permissions are the only access control",
            esc_step_path(socket)
        ));
    }
    if let Some(fw) = &spec.firmware {
        steps.push(format!(
            "UEFI firmware: code {} read-only, per-VM vars {} (copy the OVMF vars template there first if missing; never share one vars file between VMs){}",
            esc_step_path(&fw.code_path),
            esc_step_path(&fw.vars_path),
            if fw.secure_boot {
                "; Secure Boot via SMM, keys must be enrolled in the vars image"
            } else {
                ""
            }
        ));
    }
    if let Some(socket) = &spec.tpm_socket {
        steps.push(format!(
            "TPM 2.0 via swtpm: vm-run --execute --tpm-state-dir DIR spawns the guarded swtpm supervisor serving {} before QEMU and stops it after",
            esc_step_path(socket)
        ));
    }
    if spec.guest == GuestOs::Windows {
        steps.push(
            "Windows guest needs a valid Windows license; Crabby does not \
             provide or activate one"
                .into(),
        );
    }

    Ok(VmPlan {
        argv,
        daemons,
        steps,
        warnings,
        kvm,
    })
}

// ------------------------------------------- hypervisor capability model

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostOs {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl HostOs {
    pub fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypervisorKind {
    Kvm,
    HyperV,
    VirtualizationFramework,
    /// QEMU software emulation: always plannable, never fast.
    Tcg,
}

impl HypervisorKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Kvm => "KVM",
            Self::HyperV => "Hyper-V",
            Self::VirtualizationFramework => "Virtualization.framework",
            Self::Tcg => "TCG (software emulation)",
        }
    }
    pub fn host_os(self) -> Option<HostOs> {
        match self {
            Self::Kvm => Some(HostOs::Linux),
            Self::HyperV => Some(HostOs::Windows),
            Self::VirtualizationFramework => Some(HostOs::MacOs),
            Self::Tcg => None,
        }
    }
}

/// Honest availability: `Unknown` is distinct from `Unavailable`.
/// Only KVM is actually probed today (`/dev/kvm`); Hyper-V and
/// Virtualization.framework report `Unknown` on their host OS
/// until a real probe lands, and `Unavailable` elsewhere. Crabby
/// never claims acceleration it has not verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypervisorAvailability {
    Available,
    Unavailable,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HypervisorCap {
    pub kind: HypervisorKind,
    pub availability: HypervisorAvailability,
    /// Whether Crabby can emit a launch plan for it today. Only
    /// QEMU/KVM and QEMU/TCG plans exist; Hyper-V/VZ are manual.
    pub plan_supported: bool,
}

pub fn hypervisor_caps(host_os: HostOs, kvm_probed: bool) -> Vec<HypervisorCap> {
    [
        HypervisorKind::Kvm,
        HypervisorKind::HyperV,
        HypervisorKind::VirtualizationFramework,
        HypervisorKind::Tcg,
    ]
    .into_iter()
    .map(|kind| {
        let availability = match kind {
            HypervisorKind::Kvm => {
                if host_os != HostOs::Linux {
                    HypervisorAvailability::Unavailable
                } else if kvm_probed {
                    HypervisorAvailability::Available
                } else {
                    HypervisorAvailability::Unavailable
                }
            }
            HypervisorKind::Tcg => HypervisorAvailability::Available,
            other => {
                if other.host_os() == Some(host_os) {
                    HypervisorAvailability::Unknown
                } else {
                    HypervisorAvailability::Unavailable
                }
            }
        };
        HypervisorCap {
            kind,
            availability,
            plan_supported: matches!(kind, HypervisorKind::Kvm | HypervisorKind::Tcg),
        }
    })
    .collect()
}

/// Best accelerated hypervisor Crabby can honestly plan with.
pub fn preferred_hypervisor(caps: &[HypervisorCap]) -> HypervisorKind {
    caps.iter()
        .find(|c| {
            c.plan_supported
                && c.availability == HypervisorAvailability::Available
                && c.kind != HypervisorKind::Tcg
        })
        .map(|c| c.kind)
        .unwrap_or(HypervisorKind::Tcg)
}

// ---------------------------------------------- integration & snapshots

/// Clipboard/drag-and-drop policy reflected in the plan steps.
/// Direction and size caps are policy for the guest-agent channel;
/// enforcement lives in the agent, not claimed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipboardPolicy {
    pub enabled: bool,
    pub host_to_guest: bool,
    pub guest_to_host: bool,
    pub max_bytes: usize,
}

impl ClipboardPolicy {
    pub fn from_spec(spec: &SeamlessVmSpec) -> Self {
        Self {
            enabled: spec.shared_clipboard,
            host_to_guest: spec.shared_clipboard,
            guest_to_host: spec.shared_clipboard,
            max_bytes: if spec.shared_clipboard {
                1024 * 1024
            } else {
                0
            },
        }
    }
}

/// Per-app seamless window lifecycle inside a running guest.
/// A window is only `Mapped` after the guest agent reports it;
/// closing the host window asks the guest to close, it does not
/// kill the guest process from the host side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestWindowState {
    LaunchRequested,
    WaitingForAgent,
    Mapped,
    Focused,
    CloseRequested,
    Closed,
    Failed,
}

impl GuestWindowState {
    pub fn can_transition_to(self, next: Self) -> bool {
        use GuestWindowState::*;
        matches!(
            (self, next),
            (LaunchRequested, WaitingForAgent)
                | (LaunchRequested, Failed)
                | (WaitingForAgent, Mapped)
                | (WaitingForAgent, Failed)
                | (Mapped, Focused)
                | (Focused, Mapped)
                | (Mapped, CloseRequested)
                | (Focused, CloseRequested)
                | (CloseRequested, Closed)
                | (CloseRequested, Failed)
                | (Failed, Closed)
        )
    }
    pub fn transition(self, next: Self) -> Result<Self, String> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(format!(
                "illegal guest-window transition {self:?} -> {next:?}"
            ))
        }
    }
}

/// Snapshot/rollback gating tied to VM state: rollback and
/// offline snapshot plans require a stopped VM; a pre-launch
/// snapshot is a plan step, never silently taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotPolicy {
    None,
    PreLaunch,
    ManualOnly,
}

pub fn snapshot_plan_allowed(policy: SnapshotPolicy, state: VmState) -> Result<(), String> {
    match (policy, state) {
        (SnapshotPolicy::None, _) => Err("snapshots disabled by policy".into()),
        (_, VmState::Stopped) | (_, VmState::Failed) => Ok(()),
        (SnapshotPolicy::PreLaunch, _) => {
            Err("pre-launch snapshot must be planned before starting the VM".into())
        }
        (SnapshotPolicy::ManualOnly, _) => {
            Err("manual snapshot/rollback requires the VM stopped".into())
        }
    }
}

// ------------------------------------------------- guest-agent states

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmState {
    Stopped,
    Starting,
    /// Guest booted, agent not yet connected: windowed only.
    RunningWindowed,
    /// Agent connected: seamless windows/clipboard available.
    SeamlessReady,
    Stopping,
    Failed,
}

impl VmState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::RunningWindowed => "Running (windowed)",
            Self::SeamlessReady => "Seamless ready",
            Self::Stopping => "Stopping",
            Self::Failed => "Failed",
        }
    }

    /// Legal transitions. Notably `Starting -> SeamlessReady` is
    /// illegal: seamless is only claimed after the guest agent
    /// actually connects, never assumed at boot.
    pub fn can_transition_to(self, next: VmState) -> bool {
        use VmState::*;
        matches!(
            (self, next),
            (Stopped, Starting)
                | (Starting, RunningWindowed)
                | (Starting, Failed)
                | (RunningWindowed, SeamlessReady)
                | (SeamlessReady, RunningWindowed)
                | (RunningWindowed, Stopping)
                | (SeamlessReady, Stopping)
                | (Stopping, Stopped)
                | (Stopping, Failed)
                | (Failed, Stopped)
                | (Failed, Starting)
        )
    }

    pub fn transition(self, next: VmState) -> Result<VmState, String> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(format!(
                "illegal VM transition {} -> {}",
                self.label(),
                next.label()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostCaps {
        HostCaps {
            kvm_available: true,
            host_ram_mib: 32768,
            host_cpus: 8,
            qemu_present: true,
            virtiofsd_present: true,
            swtpm_present: true,
        }
    }

    // Unix-host fixture paths (/home/u/...): not absolute on
    // Windows, where validation correctly rejects them.
    #[cfg(unix)]
    #[test]
    fn valid_windows_spec_plans_spice_seamless() {
        let mut spec = SeamlessVmSpec::windows_default("win-apps", PathBuf::from("/vm/win.qcow2"));
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/u/Documents"),
            tag: "documents".into(),
            read_only: true,
            backend: SharedFolderBackend::NineP,
        });
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(plan.kvm);
        let joined = plan.argv.join(" ");
        assert!(joined.contains("accel=kvm"), "{joined}");
        assert!(joined.contains("com.redhat.spice.0"));
        assert!(joined.contains("mount_tag=documents"));
        assert!(joined.contains("readonly=on"));
        assert!(plan.steps.iter().any(|s| s.contains("SPICE guest tools")));
        assert!(plan.steps.iter().any(|s| s.contains("license")));
    }

    #[cfg(unix)]
    #[test]
    fn looking_glass_spec_plans_ivshmem_and_validates() {
        // Default: no IVSHMEM surface planned.
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(!plan.argv.join(" ").contains("ivshmem"));

        let mut spec = spec;
        spec.looking_glass = Some(LookingGlassVm {
            shm_path: PathBuf::from("/dev/shm/looking-glass"),
            width: 2560,
            height: 1440,
        });
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        // 2560x1440 sizes to 64 MiB, matching looking-glass plan.
        assert!(
            joined.contains(
                "memory-backend-file,id=ivshmem,share=on,mem-path=/dev/shm/looking-glass,size=64M"
            ),
            "{joined}"
        );
        assert!(joined.contains("ivshmem-plain,memdev=ivshmem,bus=pcie.0"));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("looking-glass prepare")));
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("passed-through GPU")));

        // Hostile specs refuse instead of planning.
        for bad in [
            LookingGlassVm {
                shm_path: PathBuf::from("relative/shm"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/a,b"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/has space"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/looking-glass/"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/../etc/lg"),
                width: 1920,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/looking-glass"),
                width: 100,
                height: 1080,
            },
            LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/looking-glass"),
                width: 1920,
                height: 9999,
            },
        ] {
            let mut spec = spec.clone();
            spec.looking_glass = Some(bad);
            assert!(build_vm_plan(&spec, &host(), "qemu-system-x86_64").is_err());
        }

        // Off-tmpfs path plans but warns.
        let mut spec = spec;
        spec.looking_glass.as_mut().unwrap().shm_path = PathBuf::from("/home/u/lg-shm");
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("not under /dev/shm")));
    }

    #[cfg(unix)]
    #[test]
    fn all_seamless_toggles_off_omit_vdagent_channel() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.seamless_windows = false;
        spec.shared_clipboard = false;
        spec.drag_and_drop = false;
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(!joined.contains("vdagent"), "{joined}");
        assert!(!joined.contains("com.redhat.spice.0"), "{joined}");
        // The console display itself stays.
        assert!(joined.contains("spice-app"), "{joined}");
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("no vdagent channel is planned")));
        assert!(!plan
            .warnings
            .iter()
            .any(|w| w.contains("enforced by guest-agent")));
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_off_but_seamless_on_keeps_channel_with_warning() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.shared_clipboard = false;
        spec.drag_and_drop = false;
        assert!(spec.seamless_windows);
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("com.redhat.spice.0"), "{joined}");
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("enforced by guest-agent")),
            "{:?}",
            plan.warnings
        );
        assert!(plan.steps.iter().any(|s| s.contains("must not sync it")));
    }

    #[cfg(unix)]
    #[test]
    fn qmp_socket_plans_monitor_chardev_and_validates() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        // No socket by default: no monitor surface planned.
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(!plan.argv.join(" ").contains("mode=control"));

        spec.qmp_socket = Some(PathBuf::from("/run/user/1000/crabby-win-qmp.sock"));
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(
            joined.contains(
                "socket,id=qmp,path=/run/user/1000/crabby-win-qmp.sock,server=on,wait=off"
            ),
            "{joined}"
        );
        assert!(joined.contains("-mon chardev=qmp,mode=control"), "{joined}");
        assert!(plan.steps.iter().any(|s| s.contains("QMP monitor socket")));

        for bad in [
            "relative/qmp.sock",
            "/run/qmp,sock",
            "/run/qmp\nsock",
            "/",
            "/run/qmp.sock/",
        ] {
            spec.qmp_socket = Some(PathBuf::from(bad));
            let v = validate_vm_spec(&spec, &host());
            assert!(
                v.errors.iter().any(|e| e.contains("QMP socket")),
                "{bad:?}: {:?}",
                v.errors
            );
        }
        // World-accessible parent (/tmp) warns: QMP is unauthenticated.
        spec.qmp_socket = Some(PathBuf::from("/tmp/crabby-qmp-test.sock"));
        let v = validate_vm_spec(&spec, &host());
        assert!(
            v.warnings.iter().any(|w| w.contains("no authentication")),
            "{:?}",
            v.warnings
        );
        // Non-UTF-8 path refused, never lossily mangled into argv.
        {
            use std::os::unix::ffi::OsStringExt;
            spec.qmp_socket = Some(PathBuf::from(std::ffi::OsString::from_vec(
                b"/run/qmp-\xff.sock".to_vec(),
            )));
            let v = validate_vm_spec(&spec, &host());
            assert!(
                v.errors.iter().any(|e| e.contains("UTF-8")),
                "{:?}",
                v.errors
            );
        }
        spec.qmp_socket = Some(PathBuf::from(format!("/{}.sock", "a".repeat(110))));
        let v = validate_vm_spec(&spec, &host());
        assert!(
            v.errors.iter().any(|e| e.contains("107 bytes")),
            "{:?}",
            v.errors
        );
    }

    #[test]
    fn validation_catches_undersized_and_bad_tags() {
        let mut spec = SeamlessVmSpec::windows_default("", PathBuf::from(""));
        spec.ram_mib = 1024;
        spec.disk_gib = 4;
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/x"),
            tag: "Bad Tag!".into(),
            read_only: false,
            backend: SharedFolderBackend::NineP,
        });
        let v = validate_vm_spec(&spec, &host());
        assert!(!v.is_ok());
        assert!(v.errors.len() >= 4, "{v:?}");
        assert!(v.warnings.iter().any(|w| w.contains("writable")));
        assert!(build_vm_plan(&spec, &host(), "qemu").is_err());
    }

    #[test]
    fn no_kvm_downgrades_with_warning_not_silence() {
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        let mut h = host();
        h.kvm_available = false;
        h.qemu_present = false;
        let plan = build_vm_plan(&spec, &h, "qemu-system-x86_64").unwrap();
        assert!(!plan.kvm);
        assert!(plan.argv.join(" ").contains("accel=tcg"));
        assert!(plan.warnings.iter().any(|w| w.contains("KVM")));
        assert!(plan.warnings.iter().any(|w| w.contains("QEMU")));
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_socket_plans_channel_on_shared_bus() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        // Default: no guest-agent surface at all.
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(!plan.argv.join(" ").contains("crabby-agent"));
        spec.guest_agent_socket = Some(PathBuf::from("/run/user/1000/crabby-agent.sock"));
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(
            joined.contains(
                "socket,id=crabby-agent,path=/run/user/1000/crabby-agent.sock,server=off"
            ),
            "{joined}"
        );
        assert!(
            joined.contains("name=org.crabbyfiles.guest-agent.0"),
            "{joined}"
        );
        // vdagent + guest-agent share one virtio-serial bus.
        assert_eq!(joined.matches("virtio-serial-pci").count(), 1, "{joined}");
        assert!(joined.contains("com.redhat.spice.0"), "{joined}");
        assert!(plan.steps.iter().any(|s| s.contains("guest-agent serve")));
        assert!(plan.steps.iter().any(|s| s.contains("still owed")));
        // Channel survives all seamless toggles off (bus planned
        // for the guest-agent port alone, no vdagent).
        spec.seamless_windows = false;
        spec.shared_clipboard = false;
        spec.drag_and_drop = false;
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("org.crabbyfiles.guest-agent.0"), "{joined}");
        assert!(!joined.contains("com.redhat.spice.0"), "{joined}");
        assert_eq!(joined.matches("virtio-serial-pci").count(), 1, "{joined}");
    }

    #[cfg(unix)]
    #[test]
    fn guest_agent_socket_validation_refuses_hostile_paths() {
        for bad in [
            "relative/agent.sock",
            "/run/user/1000/has space.sock",
            "/run/user/1000/comma,sock",
            "/run/user/1000/",
        ] {
            let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
            spec.guest_agent_socket = Some(PathBuf::from(bad));
            let v = validate_vm_spec(&spec, &host());
            assert!(!v.is_ok(), "{bad}: {v:?}");
            assert!(build_vm_plan(&spec, &host(), "qemu").is_err(), "{bad}");
        }
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.guest_agent_socket = Some(PathBuf::from(format!("/{}.sock", "a".repeat(110))));
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
    }

    #[test]
    fn seamless_requires_agent_connection() {
        use VmState::*;
        assert!(Stopped.transition(Starting).is_ok());
        assert!(Starting.transition(SeamlessReady).is_err());
        let s = Starting
            .transition(RunningWindowed)
            .unwrap()
            .transition(SeamlessReady)
            .unwrap();
        assert_eq!(s, SeamlessReady);
        // Agent disconnect drops back to windowed, not to stopped.
        assert_eq!(s.transition(RunningWindowed).unwrap(), RunningWindowed);
    }

    // Unix-host fixture paths (/home/u/...): not absolute on
    // Windows, where validation correctly rejects them.
    #[cfg(unix)]
    #[test]
    fn sensitive_shared_roots_rejected_subdir_allowed() {
        for bad in [
            "/",
            "/etc",
            "/home",
            "/home/u",
            "/root",
            "relative/dir",
            // Spelled-around forms must not bypass the root list.
            "//etc",
            "/etc/.",
            "/etc/",
            "/tmp/../etc",
            "/home//u",
            "/home/u/..",
            "/Users/u",
        ] {
            let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
            spec.shared_folders.push(SharedFolder {
                host_path: PathBuf::from(bad),
                tag: "share".into(),
                read_only: true,
                backend: SharedFolderBackend::NineP,
            });
            assert!(!validate_vm_spec(&spec, &host()).is_ok(), "{bad}");
        }
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/u/Documents"),
            tag: "documents".into(),
            read_only: true,
            backend: SharedFolderBackend::NineP,
        });
        assert!(validate_vm_spec(&spec, &host()).is_ok());
        // A share symlinked to a sensitive root is the same
        // exposure: 9p follows the link at runtime. A symlink to
        // a specific subdirectory stays allowed.
        let base = std::env::temp_dir().join(format!("crabby-shareguard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("docs")).unwrap();
        std::os::unix::fs::symlink("/etc", base.join("etclink")).unwrap();
        std::os::unix::fs::symlink(base.join("docs"), base.join("docslink")).unwrap();
        for (path, ok) in [(base.join("etclink"), false), (base.join("docslink"), true)] {
            let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
            spec.shared_folders.push(SharedFolder {
                host_path: path.clone(),
                tag: "share".into(),
                read_only: true,
                backend: SharedFolderBackend::NineP,
            });
            assert_eq!(
                validate_vm_spec(&spec, &host()).is_ok(),
                ok,
                "{}",
                path.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hypervisor_caps_honest_per_os() {
        let linux = hypervisor_caps(HostOs::Linux, true);
        assert_eq!(preferred_hypervisor(&linux), HypervisorKind::Kvm);
        let win = hypervisor_caps(HostOs::Windows, false);
        let hv = win
            .iter()
            .find(|c| c.kind == HypervisorKind::HyperV)
            .unwrap();
        assert_eq!(hv.availability, HypervisorAvailability::Unknown);
        assert!(!hv.plan_supported);
        assert_eq!(preferred_hypervisor(&win), HypervisorKind::Tcg);
        let mac = hypervisor_caps(HostOs::MacOs, false);
        assert_eq!(
            mac.iter()
                .find(|c| c.kind == HypervisorKind::Kvm)
                .unwrap()
                .availability,
            HypervisorAvailability::Unavailable
        );
    }

    #[test]
    fn guest_window_and_snapshot_gating() {
        use GuestWindowState::*;
        assert!(LaunchRequested.transition(Mapped).is_err());
        let s = LaunchRequested
            .transition(WaitingForAgent)
            .unwrap()
            .transition(Mapped)
            .unwrap()
            .transition(Focused)
            .unwrap()
            .transition(CloseRequested)
            .unwrap()
            .transition(Closed)
            .unwrap();
        assert_eq!(s, Closed);
        assert!(snapshot_plan_allowed(SnapshotPolicy::ManualOnly, VmState::Stopped).is_ok());
        assert!(snapshot_plan_allowed(SnapshotPolicy::ManualOnly, VmState::SeamlessReady).is_err());
        assert!(snapshot_plan_allowed(SnapshotPolicy::None, VmState::Stopped).is_err());
    }

    #[test]
    fn clipboard_policy_reflected_in_plan() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.shared_clipboard = false;
        spec.drag_and_drop = false;
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        assert!(plan.steps.iter().any(|s| s.contains("clipboard disabled")));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("no host filesystem access")));
    }

    #[test]
    fn qemu_detection_prefers_x86_64() {
        let dir = crate::detection::testutil::fixture_dir("qemu");
        crate::detection::testutil::make_exe(&dir.join("qemu-system-aarch64"));
        assert_eq!(
            detect_qemu(std::slice::from_ref(&dir)),
            Some(dir.join("qemu-system-aarch64"))
        );
        crate::detection::testutil::make_exe(&dir.join("qemu-system-x86_64"));
        assert_eq!(
            detect_qemu(std::slice::from_ref(&dir)),
            Some(dir.join("qemu-system-x86_64"))
        );
        assert_eq!(detect_qemu(&[dir.join("nope")]), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Unix-host fixture paths, as above.
    #[cfg(unix)]
    #[test]
    fn virtiofs_linux_guest_plans_daemon_memfd_and_device() {
        let mut spec = SeamlessVmSpec::windows_default("lin-apps", PathBuf::from("/vm/lin.qcow2"));
        spec.guest = GuestOs::Linux;
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/u/Documents"),
            tag: "documents".into(),
            read_only: true,
            backend: SharedFolderBackend::Virtiofs,
        });
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/u/Downloads"),
            tag: "downloads".into(),
            read_only: false,
            backend: SharedFolderBackend::NineP,
        });
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(
            joined.contains("memory-backend-memfd,id=mem,size=8192M,share=on"),
            "{joined}"
        );
        assert!(joined.contains("node,memdev=mem"));
        assert!(joined.contains(
            "vhost-user-fs-pci,queue-size=1024,chardev=virtiofs-documents,tag=documents"
        ));
        assert!(
            joined.contains("mount_tag=downloads"),
            "9p folder still planned"
        );
        assert_eq!(plan.daemons.len(), 1);
        let daemon = plan.daemons[0].join(" ");
        assert!(
            daemon.contains("--shared-dir=/home/u/Documents"),
            "{daemon}"
        );
        assert!(daemon.contains("--socket-path=/tmp/crabbyfiles-virtiofs-documents.sock"));
        assert!(daemon.contains("--readonly"));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("mount -t virtiofs documents")));
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_rejected_for_windows_and_warns_without_daemon() {
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/u/Documents"),
            tag: "documents".into(),
            read_only: true,
            backend: SharedFolderBackend::Virtiofs,
        });
        let v = validate_vm_spec(&spec, &host());
        assert!(
            v.errors.iter().any(|e| e.contains("no in-box driver")),
            "{v:?}"
        );
        assert!(build_vm_plan(&spec, &host(), "qemu").is_err());
        // Linux guest without virtiofsd: warning, plan still builds.
        spec.guest = GuestOs::Linux;
        let mut h = host();
        h.virtiofsd_present = false;
        let plan = build_vm_plan(&spec, &h, "qemu-system-x86_64").unwrap();
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("virtiofsd was not")));
        // 9p-only spec needs no daemon and no memfd backend.
        spec.shared_folders[0].backend = SharedFolderBackend::NineP;
        let plan = build_vm_plan(&spec, &h, "qemu-system-x86_64").unwrap();
        assert!(plan.daemons.is_empty());
        assert!(!plan.argv.join(" ").contains("memfd"));
    }

    #[test]
    fn spice_socket_wiring_and_validation() {
        let mut spec = SeamlessVmSpec::windows_default("vm", PathBuf::from("/vm/a.qcow2"));
        // Default: local spice-app, no server surface.
        let plan = build_vm_plan(&spec, &host(), "qemu").unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("spice-app"), "{joined}");
        assert!(!joined.contains("-spice "), "{joined}");
        // Socket spec: -display none + unix SPICE server, no ticket.
        spec.spice_socket = Some(PathBuf::from("/run/user/1000/crabby/spice.sock"));
        let plan = build_vm_plan(&spec, &host(), "qemu").unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("-display none"), "{joined}");
        assert!(
            joined.contains(
                "-spice unix=on,addr=/run/user/1000/crabby/spice.sock,\
                 disable-ticketing=on,image-compression=auto_glz"
            ),
            "{joined}"
        );
        assert!(!joined.contains("spice-app"), "{joined}");
        assert!(plan.steps.iter().any(|s| s.contains("SPICE client")));
        // Hostile paths are errors, never planned.
        for bad in [
            "relative.sock",
            "/tmp/has space.sock",
            "/tmp/comma,sock",
            "/tmp/dir/",
            "/tmp/../etc/spice.sock",
        ] {
            spec.spice_socket = Some(PathBuf::from(bad));
            let v = validate_vm_spec(&spec, &host());
            assert!(!v.is_ok(), "{bad} should be refused: {v:?}");
            assert!(build_vm_plan(&spec, &host(), "qemu").is_err());
        }
        spec.spice_socket = Some(PathBuf::from(format!("/{}.sock", "a".repeat(120))));
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
    }

    #[test]
    fn virtiofsd_detection_finds_path_binary() {
        let dir = crate::detection::testutil::fixture_dir("virtiofsd");
        crate::detection::testutil::make_exe(&dir.join("virtiofsd"));
        assert_eq!(
            detect_virtiofsd(std::slice::from_ref(&dir)),
            Some(dir.join("virtiofsd"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn vfio_devices_plan_through_iommu_groups() {
        use crate::vfio::{IommuGroup, PciDevice};
        let dev = |addr: &str, class: u32| PciDevice {
            address: PciAddress::parse(addr).unwrap(),
            vendor_id: 0x10de,
            device_id: 0x1234,
            class_code: class,
            driver: Some("vfio-pci".into()),
            boot_vga: false,
        };
        let groups = vec![IommuGroup {
            id: 12,
            devices: vec![dev("0000:01:00.0", 0x030000), dev("0000:01:00.1", 0x040300)],
        }];
        let mut spec = SeamlessVmSpec::windows_default("gpu-vm", PathBuf::from("/vm/gpu.qcow2"));
        spec.vfio_devices = vec![
            PciAddress::parse("01:00.0").unwrap(),
            PciAddress::parse("01:00.1").unwrap(),
        ];
        spec.vfio_primary_gpu = Some(PciAddress::parse("01:00.0").unwrap());
        // Without probed groups the passthrough spec is refused,
        // never planned unverified.
        assert!(build_vm_plan(&spec, &host(), "qemu").is_err());
        let plan = build_vm_plan_with_iommu(&spec, &host(), "qemu-system-x86_64", &groups).unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("vfio-pci,host=01:00.0"), "{joined}");
        assert!(joined.contains("x-vga=on"), "{joined}");
        assert!(plan.steps.iter().any(|s| s.contains("vfio prepare")));
        // Split group refused naming the sibling.
        spec.vfio_devices.pop();
        let err = build_vm_plan_with_iommu(&spec, &host(), "qemu", &groups).unwrap_err();
        assert!(
            err.errors.iter().any(|e| e.contains("0000:01:00.1")),
            "{err:?}"
        );
        // Primary outside the list and --no-kvm are structural errors.
        spec.vfio_primary_gpu = Some(PciAddress::parse("02:00.0").unwrap());
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        spec.vfio_primary_gpu = None;
        spec.want_kvm = false;
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn firmware_and_tpm_plan_fragments_and_hostile_paths() {
        let mut spec = SeamlessVmSpec::windows_default("win11", PathBuf::from("/vm/win11.qcow2"));
        // Default: no firmware/TPM surface, Win11 warning present.
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(!joined.contains("pflash"), "{joined}");
        assert!(!joined.contains("tpm-tis"), "{joined}");
        assert!(plan.warnings.iter().any(|w| w.contains("Windows 11")));

        spec.firmware = Some(FirmwareSpec {
            code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            vars_path: PathBuf::from("/vm/win11-vars.fd"),
            secure_boot: true,
        });
        spec.tpm_socket = Some(PathBuf::from("/run/user/1000/crabby/win11-tpm.sock"));
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let joined = plan.argv.join(" ");
        assert!(joined.contains("q35,accel=kvm,smm=on"), "{joined}");
        assert!(
            joined.contains("driver=cfi.pflash01,property=secure,value=on"),
            "{joined}"
        );
        assert!(
            joined.contains(
                "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd"
            ),
            "{joined}"
        );
        assert!(
            joined.contains("if=pflash,format=raw,unit=1,file=/vm/win11-vars.fd"),
            "{joined}"
        );
        assert!(
            joined.contains("socket,id=chrtpm,path=/run/user/1000/crabby/win11-tpm.sock"),
            "{joined}"
        );
        assert!(joined.contains("tpm-tis,tpmdev=tpm0"), "{joined}");
        assert!(!plan.warnings.iter().any(|w| w.contains("Windows 11")));
        assert!(plan.warnings.iter().any(|w| w.contains("cannot verify")));
        assert!(plan.steps.iter().any(|s| s.contains("swtpm")));

        // Hostile: relative, comma, same code/vars, long socket.
        for mutate in [
            |s: &mut SeamlessVmSpec| {
                s.firmware.as_mut().unwrap().code_path = PathBuf::from("relative.fd")
            },
            |s: &mut SeamlessVmSpec| {
                s.firmware.as_mut().unwrap().vars_path = PathBuf::from("/vm/a,b.fd")
            },
            |s: &mut SeamlessVmSpec| {
                let fw = s.firmware.as_mut().unwrap();
                fw.vars_path = fw.code_path.clone();
            },
            |s: &mut SeamlessVmSpec| {
                s.tpm_socket = Some(PathBuf::from(format!("/{}.sock", "x".repeat(120))))
            },
            |s: &mut SeamlessVmSpec| s.tpm_socket = Some(PathBuf::from("/tmp/../etc/tpm.sock")),
        ] {
            let mut bad = spec.clone();
            mutate(&mut bad);
            assert!(!validate_vm_spec(&bad, &host()).is_ok());
            assert!(build_vm_plan(&bad, &host(), "qemu").is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_parent_symlink_refused_for_all_vm_sockets() {
        // A symlinked parent component would land the bound
        // socket in the link target; the guest-agent bind and
        // swtpm supervisor already refuse this at execute, so
        // spec validation refuses it at plan for every socket.
        let base =
            std::env::temp_dir().join(format!("crabby-vm-sock-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim");
        let plain = base.join("plain");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        std::os::unix::fs::symlink(&victim, base.join("linked")).unwrap();
        let linked_sock = base.join("linked").join("vm.sock");
        let plain_sock = plain.join("vm.sock");

        for set in [
            (|s: &mut SeamlessVmSpec, p: PathBuf| s.guest_agent_socket = Some(p))
                as fn(&mut SeamlessVmSpec, PathBuf),
            |s: &mut SeamlessVmSpec, p: PathBuf| s.qmp_socket = Some(p),
            |s: &mut SeamlessVmSpec, p: PathBuf| s.spice_socket = Some(p),
            |s: &mut SeamlessVmSpec, p: PathBuf| s.tpm_socket = Some(p),
        ] {
            let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
            set(&mut spec, linked_sock.clone());
            let v = validate_vm_spec(&spec, &host());
            assert!(
                v.errors.iter().any(|e| e.contains("symlinked component")),
                "{v:?}"
            );
            assert!(build_vm_plan(&spec, &host(), "qemu").is_err());
            // Same socket under a plain directory validates.
            set(&mut spec, plain_sock.clone());
            assert!(validate_vm_spec(&spec, &host()).is_ok());
        }
        // Nothing was created in the link target.
        assert!(!victim.join("vm.sock").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn qemu_bound_socket_problems_refuse_existing_paths() {
        // vm-run --execute must not hand QEMU an occupied
        // QMP/SPICE socket path to unlink and replace; the
        // guest-agent socket (QEMU connects) and TPM socket
        // (swtpm supervisor refuses) are not this check's job.
        let base =
            std::env::temp_dir().join(format!("crabby-vm-sock-exists-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let qmp = base.join("qmp.sock");
        let spice = base.join("spice.sock");
        let guest = base.join("guest.sock");
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.qmp_socket = Some(qmp.clone());
        spec.spice_socket = Some(spice.clone());
        spec.guest_agent_socket = Some(guest.clone());
        // Nothing there yet: no problems.
        assert!(qemu_bound_socket_problems(&spec).is_empty());
        // A regular file at the QMP path and a dangling symlink
        // at the SPICE path are both refused, victim intact.
        std::fs::write(&qmp, b"victim").unwrap();
        std::os::unix::fs::symlink(base.join("gone"), &spice).unwrap();
        std::fs::write(&guest, b"served").unwrap();
        let problems = qemu_bound_socket_problems(&spec);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("QMP"), "{problems:?}");
        assert!(problems[1].contains("SPICE"), "{problems:?}");
        assert_eq!(std::fs::read(&qmp).unwrap(), b"victim");
        assert!(spice.symlink_metadata().unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn cross_field_collisions_and_share_containment_refused() {
        let base = || SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        // Disk == QMP socket (normalized spelling), vars == disk,
        // spice == guest-agent, LG == qmp: all collisions.
        let mut spec = base();
        spec.qmp_socket = Some(PathBuf::from("/vm/sub/../win.qcow2"));
        let v = validate_vm_spec(&spec, &host());
        assert!(v.errors.iter().any(|e| e.contains("collides")), "{v:?}");

        let mut spec = base();
        spec.firmware = Some(FirmwareSpec {
            code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            vars_path: PathBuf::from("/vm/win.qcow2"),
            secure_boot: false,
        });
        assert!(!validate_vm_spec(&spec, &host()).is_ok());

        let mut spec = base();
        spec.spice_socket = Some(PathBuf::from("/run/user/1000/same.sock"));
        spec.guest_agent_socket = Some(PathBuf::from("/run/user/1000/./same.sock"));
        let v = validate_vm_spec(&spec, &host());
        assert!(v.errors.iter().any(|e| e.contains("collides")), "{v:?}");

        let mut spec = base();
        spec.qmp_socket = Some(PathBuf::from("/run/user/1000/qmp.sock"));
        spec.looking_glass = Some(LookingGlassVm {
            shm_path: PathBuf::from("/run/user/1000/qmp.sock"),
            width: 1920,
            height: 1080,
        });
        assert!(!validate_vm_spec(&spec, &host()).is_ok());

        // Share containing the disk, and share == vars parent.
        let mut spec = base();
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/vm"),
            tag: "vmshare".into(),
            read_only: true,
            backend: SharedFolderBackend::NineP,
        });
        let v = validate_vm_spec(&spec, &host());
        assert!(
            v.errors.iter().any(|e| e.contains("contains the disk")),
            "{v:?}"
        );
        // Sibling prefix is not containment.
        spec.shared_folders[0].host_path = PathBuf::from("/vm2");
        assert!(validate_vm_spec(&spec, &host()).is_ok());

        // Mixed ro/rw nested shares refused; same-access nested ok.
        let mut spec = base();
        spec.shared_folders = vec![
            SharedFolder {
                host_path: PathBuf::from("/home/u/data"),
                tag: "data".into(),
                read_only: false,
                backend: SharedFolderBackend::NineP,
            },
            SharedFolder {
                host_path: PathBuf::from("/home/u/data/inner"),
                tag: "inner".into(),
                read_only: true,
                backend: SharedFolderBackend::NineP,
            },
        ];
        let v = validate_vm_spec(&spec, &host());
        assert!(v.errors.iter().any(|e| e.contains("mixed")), "{v:?}");
        spec.shared_folders[1].read_only = false;
        assert!(validate_vm_spec(&spec, &host()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_descendants_caps_and_path_shape_refused() {
        let share = |path: &str, read_only: bool| {
            let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
            spec.shared_folders.push(SharedFolder {
                host_path: PathBuf::from(path),
                tag: "share".into(),
                read_only,
                backend: SharedFolderBackend::NineP,
            });
            validate_vm_spec(&spec, &host())
        };
        for path in ["/proc/1", "/sys/kernel", "/dev/shm/x", "/root/docs"] {
            assert!(!share(path, false).is_ok(), "rw {path}");
        }
        for path in [
            "/home/u/.ssh",
            "/home/u/.ssh/keys",
            "/home/u/.gnupg/private",
        ] {
            assert!(!share(path, true).is_ok(), "ro {path}");
            assert!(!share(path, false).is_ok(), "rw {path}");
        }
        assert!(share("/home/u/Documents", false).is_ok());

        // Structural maxima.
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.vcpus = MAX_VCPUS + 1;
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        spec.vcpus = 4;
        spec.ram_mib = MAX_RAM_MIB + 1;
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        spec.ram_mib = 8192;
        spec.disk_gib = MAX_DISK_GIB + 1;
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        spec.disk_gib = 64;
        spec.shared_folders = (0..=MAX_SHARED_FOLDERS)
            .map(|i| SharedFolder {
                host_path: PathBuf::from(format!("/home/u/share{i}")),
                tag: format!("share{i}"),
                read_only: true,
                backend: SharedFolderBackend::NineP,
            })
            .collect();
        assert!(!validate_vm_spec(&spec, &host()).is_ok());

        // Relative / control-char disk and share paths.
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("relative.qcow2"));
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/bad\u{1b}.qcow2"));
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        assert!(!share("/home/u/bad\u{7}", true).is_ok());
        assert!(!share("relative/share", true).is_ok());
        // Non-UTF8 disk/share/guest-agent paths.
        use std::os::unix::ffi::OsStringExt;
        let bad = PathBuf::from(std::ffi::OsString::from_vec(b"/vm/bad\xff.qcow2".to_vec()));
        let spec = SeamlessVmSpec::windows_default("win", bad.clone());
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.guest_agent_socket = Some(bad);
        assert!(!validate_vm_spec(&spec, &host()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn operator_steps_shell_escape_hostile_paths() {
        // `;`, `$(...)`, and backticks in a stored disk path must
        // reach the printed qemu-img step as one quoted argument.
        let spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/a;$(id)`id`.qcow2"));
        let plan = build_vm_plan(&spec, &host(), "qemu-system-x86_64").unwrap();
        let step = &plan.steps[0];
        assert!(step.contains("'/vm/a;$(id)`id`.qcow2'"), "{step}");
        assert!(!step.contains("qcow2 /vm/a;"), "{step}");
    }

    #[cfg(unix)]
    #[test]
    fn firmware_vars_hardlink_to_code_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-vm-fw-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let code = base.join("OVMF_CODE.fd");
        let vars = base.join("vars.fd");
        std::fs::write(&code, b"code").unwrap();
        std::fs::hard_link(&code, &vars).unwrap();
        let mut spec = SeamlessVmSpec::windows_default("win", PathBuf::from("/vm/win.qcow2"));
        spec.firmware = Some(FirmwareSpec {
            code_path: code,
            vars_path: vars,
            secure_boot: false,
        });
        let v = validate_vm_spec(&spec, &host());
        assert!(
            v.errors.iter().any(|e| e.contains("different files")),
            "{v:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
