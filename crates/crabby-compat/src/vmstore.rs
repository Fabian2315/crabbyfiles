//! VM spec registry: persistence for [`SeamlessVmSpec`] so a
//! user-defined VM (guest, vCPUs/RAM/disk, network, seamless
//! toggles, shared folders) can be saved once and planned/run by
//! name instead of vm-plan/vm-run only ever building the built-in
//! default spec.
//!
//! Honest scope: this stores and re-validates specs. It creates
//! no disk image, spawns no QEMU, and a stored spec is not proof
//! the guest was ever installed or booted. Structural rules are
//! the same ones [`validate_vm_spec`] enforces at plan time
//! (name/disk argv safety, RAM/disk minimums, shared-folder
//! sensitive-root and tag rules, virtiofs guest rule), checked
//! on add and again on load, so a hand-edited registry cannot
//! smuggle in a spec the planner would refuse. Host-dependent
//! warnings (oversubscription, missing KVM/QEMU/virtiofsd) are
//! deliberately not load errors: they depend on the machine the
//! plan runs on, not on the stored spec.

use crate::textfmt::{esc, open_store_file, refuse_symlinked_store_parent, unesc_strict};
use crate::vfio::PciAddress;
use crate::vm::{
    validate_vm_spec, FirmwareSpec, GuestOs, HostCaps, LookingGlassVm, NetworkMode, SeamlessVmSpec,
    SharedFolder, SharedFolderBackend,
};
use std::path::{Path, PathBuf};

/// Registry files are small hand-editable text; anything larger
/// is not a registry we wrote, so refuse rather than parse it.
pub const MAX_VM_REGISTRY_BYTES: u64 = 1024 * 1024;
/// Bounds so a hostile or corrupted file cannot materialize an
/// unbounded spec list.
pub const MAX_REGISTERED_VMS: usize = 64;
pub const MAX_SHARED_FOLDERS_PER_VM: usize = 16;

#[derive(Clone, Debug, Default)]
pub struct VmRegistry {
    pub vms: Vec<SeamlessVmSpec>,
}

/// Structural validation only: host caps are set permissive so
/// machine-dependent warnings never reject a stored spec, while
/// every error `validate_vm_spec` can raise stays an error.
fn structural_errors(spec: &SeamlessVmSpec) -> Vec<String> {
    let host = HostCaps {
        kvm_available: true,
        host_ram_mib: 0,
        host_cpus: 0,
        qemu_present: true,
        virtiofsd_present: true,
        swtpm_present: true,
    };
    validate_vm_spec(spec, &host).errors
}

fn guest_word(guest: GuestOs) -> &'static str {
    match guest {
        GuestOs::Windows => "windows",
        GuestOs::Linux => "linux",
    }
}

fn network_word(network: NetworkMode) -> &'static str {
    match network {
        NetworkMode::Nat => "nat",
        NetworkMode::HostOnly => "host-only",
        NetworkMode::Off => "off",
    }
}

fn flag(v: bool) -> &'static str {
    if v {
        "1"
    } else {
        "0"
    }
}

fn parse_flag(s: &str) -> Option<bool> {
    match s {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

impl VmRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&SeamlessVmSpec> {
        self.vms.iter().find(|v| v.name == name)
    }

    /// Register a spec. Duplicate names and structurally invalid
    /// specs are refused; nothing is stored on refusal.
    pub fn add(&mut self, spec: SeamlessVmSpec) -> Result<(), String> {
        if self.vms.len() >= MAX_REGISTERED_VMS {
            return Err(format!(
                "VM registry is full ({MAX_REGISTERED_VMS} VMs); remove one first"
            ));
        }
        if spec.shared_folders.len() > MAX_SHARED_FOLDERS_PER_VM {
            return Err(format!(
                "VM {:?} has {} shared folders (max {MAX_SHARED_FOLDERS_PER_VM})",
                spec.name,
                spec.shared_folders.len()
            ));
        }
        if self.get(&spec.name).is_some() {
            return Err(format!(
                "a VM named {:?} is already registered; remove it first",
                spec.name
            ));
        }
        let errors = structural_errors(&spec);
        if !errors.is_empty() {
            return Err(format!(
                "VM {:?} is not a valid spec: {}",
                spec.name,
                errors.join("; ")
            ));
        }
        self.vms.push(spec);
        Ok(())
    }

    /// Unregister by name. The disk image and shared folders are
    /// untouched; this only forgets the spec.
    pub fn remove(&mut self, name: &str) -> Result<SeamlessVmSpec, String> {
        let Some(pos) = self.vms.iter().position(|v| v.name == name) else {
            return Err(format!("no VM named {name:?} is registered"));
        };
        Ok(self.vms.remove(pos))
    }

    /// Tab-separated text form, fields escaped via `textfmt`:
    /// `vm` lines carry the spec, `share` lines its folders.
    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat VM registry v1\n");
        for vm in &self.vms {
            out.push_str(&format!(
                "vm\t{}\t{}\t{}\t{}\t{}\t{}\t{}{}{}{}\t{}\n",
                esc(&vm.name),
                guest_word(vm.guest),
                vm.vcpus,
                vm.ram_mib,
                vm.disk_gib,
                network_word(vm.network),
                flag(vm.seamless_windows),
                flag(vm.shared_clipboard),
                flag(vm.drag_and_drop),
                flag(vm.want_kvm),
                esc(&vm.disk_path.to_string_lossy()),
            ));
            for addr in &vm.vfio_devices {
                out.push_str(&format!("vfio-device\t{}\t{}\n", esc(&vm.name), addr));
            }
            if let Some(primary) = vm.vfio_primary_gpu {
                out.push_str(&format!("vfio-primary\t{}\t{}\n", esc(&vm.name), primary));
            }
            if let Some(lg) = &vm.looking_glass {
                out.push_str(&format!(
                    "looking-glass\t{}\t{}\t{}\t{}\n",
                    esc(&vm.name),
                    lg.width,
                    lg.height,
                    esc(&lg.shm_path.to_string_lossy()),
                ));
            }
            if let Some(socket) = &vm.spice_socket {
                out.push_str(&format!(
                    "spice-socket\t{}\t{}\n",
                    esc(&vm.name),
                    esc(&socket.to_string_lossy()),
                ));
            }
            // Named line, not a 10th vm field: #396's qmp socket
            // claimed that position too, and a positional union
            // would make field 10 ambiguous (Remy, #399). Named
            // lines union cleanly, as #402's looking-glass line.
            if let Some(socket) = &vm.guest_agent_socket {
                out.push_str(&format!(
                    "guest-agent-socket\t{}\t{}\n",
                    esc(&vm.name),
                    esc(&socket.to_string_lossy()),
                ));
            }
            // Named line, not a 10th vm field: #399's guest-agent
            // socket claimed that position too, and a positional
            // union would make field 10 ambiguous (Remy, #399).
            if let Some(socket) = &vm.qmp_socket {
                out.push_str(&format!(
                    "qmp-socket\t{}\t{}\n",
                    esc(&vm.name),
                    esc(&socket.to_string_lossy()),
                ));
            }
            if let Some(fw) = &vm.firmware {
                out.push_str(&format!(
                    "firmware\t{}\t{}\t{}\t{}\n",
                    esc(&vm.name),
                    flag(fw.secure_boot),
                    esc(&fw.code_path.to_string_lossy()),
                    esc(&fw.vars_path.to_string_lossy()),
                ));
            }
            if let Some(socket) = &vm.tpm_socket {
                out.push_str(&format!(
                    "tpm-socket\t{}\t{}\n",
                    esc(&vm.name),
                    esc(&socket.to_string_lossy()),
                ));
            }
            for folder in &vm.shared_folders {
                out.push_str(&format!(
                    "share\t{}\t{}\t{}\t{}\t{}\n",
                    esc(&vm.name),
                    esc(&folder.tag),
                    flag(folder.read_only),
                    folder.backend.label(),
                    esc(&folder.host_path.to_string_lossy()),
                ));
            }
        }
        out
    }

    /// Parse the text form. Malformed, duplicate, over-cap, or
    /// structurally invalid entries are skipped and counted,
    /// never silently repaired; valid entries still load.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut registry = Self::new();
        let mut skipped = 0usize;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.first().copied() {
                Some("vm") => match parse_vm_line(&fields) {
                    Some(spec)
                        if registry.vms.len() < MAX_REGISTERED_VMS
                            && registry.get(&spec.name).is_none() =>
                    {
                        registry.vms.push(spec);
                    }
                    _ => skipped += 1,
                },
                Some("vfio-device") | Some("vfio-primary") => {
                    if !parse_vfio_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("looking-glass") => {
                    if !parse_looking_glass_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("spice-socket") => {
                    if !parse_spice_socket_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("guest-agent-socket") => {
                    if !parse_guest_agent_socket_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("qmp-socket") => {
                    if !parse_qmp_socket_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("firmware") => {
                    if !parse_firmware_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("tpm-socket") => {
                    if !parse_tpm_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                Some("share") => {
                    if !parse_share_line(&fields, &mut registry) {
                        skipped += 1;
                    }
                }
                _ => skipped += 1,
            }
        }
        // Re-validate assembled specs: a share line can make a
        // spec invalid (sensitive root, virtiofs on Windows,
        // duplicate tag) even when each line parsed cleanly.
        let before = registry.vms.len();
        registry
            .vms
            .retain(|spec| structural_errors(spec).is_empty());
        skipped += before - registry.vms.len();
        (registry, skipped)
    }
}

fn parse_vm_line(fields: &[&str]) -> Option<SeamlessVmSpec> {
    // 9 fields = pre-QMP-socket registry; 10th field is the
    // optional QMP socket path (empty = none).
    if fields.len() != 9 {
        return None;
    }
    let guest = match fields[2] {
        "windows" => GuestOs::Windows,
        "linux" => GuestOs::Linux,
        _ => return None,
    };
    let network = match fields[6] {
        "nat" => NetworkMode::Nat,
        "host-only" => NetworkMode::HostOnly,
        "off" => NetworkMode::Off,
        _ => return None,
    };
    let flags: Vec<char> = fields[7].chars().collect();
    if flags.len() != 4 {
        return None;
    }
    let flag_at = |i: usize| parse_flag(&flags[i].to_string());
    Some(SeamlessVmSpec {
        name: unesc_strict(fields[1])?,
        guest,
        vcpus: fields[3].parse().ok()?,
        ram_mib: fields[4].parse().ok()?,
        disk_gib: fields[5].parse().ok()?,
        shared_folders: Vec::new(),
        seamless_windows: flag_at(0)?,
        shared_clipboard: flag_at(1)?,
        drag_and_drop: flag_at(2)?,
        network,
        spice_socket: None,
        want_kvm: flag_at(3)?,
        vfio_devices: Vec::new(),
        vfio_primary_gpu: None,
        firmware: None,
        tpm_socket: None,
        disk_path: PathBuf::from(unesc_strict(fields[8])?),
        looking_glass: None,
        guest_agent_socket: None,
        qmp_socket: None,
    })
}

fn parse_vfio_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 3 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    let Ok(addr) = PciAddress::parse(fields[2]) else {
        return false;
    };
    match fields[0] {
        "vfio-device" => {
            if vm.vfio_devices.len() >= 16 || vm.vfio_devices.contains(&addr) {
                return false;
            }
            vm.vfio_devices.push(addr);
            true
        }
        _ => {
            if vm.vfio_primary_gpu.is_some() {
                return false;
            }
            vm.vfio_primary_gpu = Some(addr);
            true
        }
    }
}

fn parse_looking_glass_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 5 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    // One IVSHMEM surface per VM; a second line is corruption,
    // not an override. Bounds/path rules are re-checked by the
    // structural validation pass after parsing.
    if vm.looking_glass.is_some() {
        return false;
    }
    let (Ok(width), Ok(height)) = (fields[2].parse(), fields[3].parse()) else {
        return false;
    };
    let Some(shm_path) = unesc_strict(fields[4]) else {
        return false;
    };
    vm.looking_glass = Some(LookingGlassVm {
        shm_path: PathBuf::from(shm_path),
        width,
        height,
    });
    true
}

fn parse_spice_socket_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 3 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    if vm.spice_socket.is_some() || fields[2].is_empty() {
        return false;
    }
    let Some(socket) = unesc_strict(fields[2]) else {
        return false;
    };
    vm.spice_socket = Some(PathBuf::from(socket));
    true
}

fn parse_guest_agent_socket_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 3 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    // One channel per VM; a second line is corruption, not an
    // override. Path rules are re-checked by the structural
    // validation pass after parsing.
    if vm.guest_agent_socket.is_some() || fields[2].is_empty() {
        return false;
    }
    let Some(socket) = unesc_strict(fields[2]) else {
        return false;
    };
    vm.guest_agent_socket = Some(PathBuf::from(socket));
    true
}

fn parse_qmp_socket_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 3 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    if vm.qmp_socket.is_some() || fields[2].is_empty() {
        return false;
    }
    let Some(socket) = unesc_strict(fields[2]) else {
        return false;
    };
    vm.qmp_socket = Some(PathBuf::from(socket));
    true
}
/// Named `firmware` line (not a vm-line field, so it unions
/// with other named lines): ghost/duplicate lines skip; a
/// hostile path invalidates the assembled spec on re-validation.
fn parse_firmware_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 5 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    if vm.firmware.is_some() {
        return false;
    }
    let Some(secure_boot) = parse_flag(fields[2]) else {
        return false;
    };
    let (Some(code_path), Some(vars_path)) = (unesc_strict(fields[3]), unesc_strict(fields[4]))
    else {
        return false;
    };
    vm.firmware = Some(FirmwareSpec {
        code_path: PathBuf::from(code_path),
        vars_path: PathBuf::from(vars_path),
        secure_boot,
    });
    true
}

fn parse_tpm_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 3 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    if vm.tpm_socket.is_some() {
        return false;
    }
    let Some(socket) = unesc_strict(fields[2]) else {
        return false;
    };
    vm.tpm_socket = Some(PathBuf::from(socket));
    true
}

fn parse_share_line(fields: &[&str], registry: &mut VmRegistry) -> bool {
    if fields.len() != 6 {
        return false;
    }
    let Some(name) = unesc_strict(fields[1]) else {
        return false;
    };
    let Some(vm) = registry.vms.iter_mut().find(|v| v.name == name) else {
        return false;
    };
    if vm.shared_folders.len() >= MAX_SHARED_FOLDERS_PER_VM {
        return false;
    }
    let Some(read_only) = parse_flag(fields[3]) else {
        return false;
    };
    let backend = match fields[4] {
        "9p" => SharedFolderBackend::NineP,
        "virtiofs" => SharedFolderBackend::Virtiofs,
        _ => return false,
    };
    let (Some(host_path), Some(tag)) = (unesc_strict(fields[5]), unesc_strict(fields[2])) else {
        return false;
    };
    vm.shared_folders.push(SharedFolder {
        host_path: PathBuf::from(host_path),
        tag,
        read_only,
        backend,
    });
    true
}

/// Load a registry file: missing file = empty registry with
/// `existed=false` (read-only callers must not create it), size
/// capped before parsing, non-UTF-8 refused. Returns
/// `(registry, skipped_lines, existed)`.
pub fn load_vm_registry_file(path: &Path) -> std::io::Result<(VmRegistry, usize, bool)> {
    use std::io::Read;
    let file = match open_store_file(path, "VM registry") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((VmRegistry::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_VM_REGISTRY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VM_REGISTRY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "VM registry exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "VM registry is not UTF-8")
    })?;
    let (registry, skipped) = VmRegistry::parse(&text);
    Ok((registry, skipped, true))
}

/// Save a registry file atomically (temp + rename, 0600 on
/// Unix). A symlinked or non-file target is refused, mirroring
/// the prefix/image registries: writing through a symlink could
/// clobber an unrelated file, and the registry records local
/// disk/share paths.
/// Re-validate a registry about to be saved: `vms` is a pub
/// field, so save is the last gate. Entry caps, duplicate
/// names, structurally invalid specs, duplicate/over-cap VFIO
/// devices, and non-UTF-8 paths (which `to_text` would
/// lossy-mangle into different paths) are refused, as is a
/// serialized form over the load cap.
fn validate_vm_registry_for_save(registry: &VmRegistry) -> std::io::Result<String> {
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
    if registry.vms.len() > MAX_REGISTERED_VMS {
        return Err(invalid(format!(
            "VM registry holds {} VMs (max {MAX_REGISTERED_VMS}); refusing to save",
            registry.vms.len()
        )));
    }
    for (i, vm) in registry.vms.iter().enumerate() {
        if registry.vms[..i].iter().any(|other| other.name == vm.name) {
            return Err(invalid(format!(
                "VM {:?} is registered twice; refusing to save",
                vm.name
            )));
        }
        if vm.shared_folders.len() > MAX_SHARED_FOLDERS_PER_VM {
            return Err(invalid(format!(
                "VM {:?} has {} shared folders (max {MAX_SHARED_FOLDERS_PER_VM}); refusing to save",
                vm.name,
                vm.shared_folders.len()
            )));
        }
        if vm.vfio_devices.len() > 16
            || vm
                .vfio_devices
                .iter()
                .enumerate()
                .any(|(j, addr)| vm.vfio_devices[..j].contains(addr))
        {
            return Err(invalid(format!(
                "VM {:?} has duplicate or over-cap VFIO devices; refusing to save",
                vm.name
            )));
        }
        let paths: Vec<&Path> = std::iter::once(vm.disk_path.as_path())
            .chain(vm.looking_glass.as_ref().map(|lg| lg.shm_path.as_path()))
            .chain(vm.spice_socket.as_deref())
            .chain(vm.guest_agent_socket.as_deref())
            .chain(vm.qmp_socket.as_deref())
            .chain(vm.tpm_socket.as_deref())
            .chain(
                vm.firmware
                    .as_ref()
                    .into_iter()
                    .flat_map(|fw| [fw.code_path.as_path(), fw.vars_path.as_path()]),
            )
            .chain(vm.shared_folders.iter().map(|f| f.host_path.as_path()))
            .collect();
        if let Some(path) = paths.iter().find(|path| path.to_str().is_none()) {
            return Err(invalid(format!(
                "VM {:?} path {} is not valid UTF-8; refusing to save it lossy",
                vm.name,
                path.display()
            )));
        }
        let errors = structural_errors(vm);
        if !errors.is_empty() {
            return Err(invalid(format!(
                "VM {:?} is not a valid spec ({}); refusing to save",
                vm.name,
                errors.join("; ")
            )));
        }
    }
    let text = registry.to_text();
    if text.len() as u64 > MAX_VM_REGISTRY_BYTES {
        return Err(invalid(format!(
            "serialized VM registry is {} bytes, over the {MAX_VM_REGISTRY_BYTES}-byte load cap; refusing to save",
            text.len()
        )));
    }
    Ok(text)
}

pub fn save_vm_registry_file(path: &Path, registry: &VmRegistry) -> std::io::Result<()> {
    let text = validate_vm_registry_for_save(registry)?;
    refuse_symlinked_store_parent(path, "VM registry")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write VM registry through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VM registry path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "registry".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Cleanup removes only the temp file this call created
    // (identity-pinned at creation): a pre-existing temp path
    // makes create_new fail and must survive untouched.
    let mut created: Option<(u64, u64)> = None;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = file.metadata() {
                created = Some((meta.dev(), meta.ino()));
            }
        }
        #[cfg(not(unix))]
        {
            created = Some((0, 0));
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() {
        if let Some(identity) = created {
            #[cfg(unix)]
            let still_ours = {
                use std::os::unix::fs::MetadataExt;
                std::fs::symlink_metadata(&tmp)
                    .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == identity)
                    .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let still_ours = {
                let _ = identity;
                true
            };
            if still_ours {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str) -> SeamlessVmSpec {
        let mut spec =
            SeamlessVmSpec::windows_default(name, PathBuf::from(format!("/vm/{name}.qcow2")));
        spec.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("/home/user/Documents"),
            tag: "docs".into(),
            read_only: true,
            backend: SharedFolderBackend::NineP,
        });
        spec
    }

    #[test]
    fn registry_round_trips_and_refuses_duplicates_and_invalid() {
        let mut registry = VmRegistry::new();
        let mut linux = spec("linux-dev");
        linux.guest = GuestOs::Linux;
        linux.network = NetworkMode::HostOnly;
        linux.shared_clipboard = false;
        linux.shared_folders[0].backend = SharedFolderBackend::Virtiofs;
        linux.spice_socket = Some(PathBuf::from("/run/user/1000/crabby/spice.sock"));
        registry.add(spec("windows-apps")).unwrap();
        registry.add(linux).unwrap();
        assert!(registry.add(spec("windows-apps")).is_err());
        let mut bad = spec("tiny");
        bad.ram_mib = 512;
        assert!(registry.add(bad).is_err());
        let mut sensitive = spec("greedy");
        sensitive.shared_folders[0].host_path = PathBuf::from("/etc");
        assert!(registry.add(sensitive).is_err());

        let (loaded, skipped) = VmRegistry::parse(&registry.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(loaded.vms.len(), 2);
        let win = loaded.get("windows-apps").unwrap();
        assert_eq!(win.guest, GuestOs::Windows);
        assert_eq!(win.vcpus, 4);
        assert_eq!(win.disk_path, PathBuf::from("/vm/windows-apps.qcow2"));
        assert_eq!(win.shared_folders.len(), 1);
        assert!(win.shared_folders[0].read_only);
        assert!(win.vfio_devices.is_empty() && win.vfio_primary_gpu.is_none());
        let lin = loaded.get("linux-dev").unwrap();
        assert_eq!(lin.network, NetworkMode::HostOnly);
        assert!(!lin.shared_clipboard);
        assert_eq!(lin.shared_folders[0].backend, SharedFolderBackend::Virtiofs);
        assert_eq!(
            lin.spice_socket,
            Some(PathBuf::from("/run/user/1000/crabby/spice.sock"))
        );
        assert_eq!(win.spice_socket, None);
        // Ghost/duplicate/hostile spice-socket lines are skipped;
        // a relative socket makes the assembled spec invalid.
        let text = format!(
            "{}\nspice-socket\tghost\t/tmp/x.sock\n\
             spice-socket\tlinux-dev\t/tmp/y.sock\n",
            registry.to_text().trim_end()
        );
        let (loaded2, skipped2) = VmRegistry::parse(&text);
        assert_eq!(skipped2, 2);
        assert_eq!(
            loaded2.get("linux-dev").unwrap().spice_socket,
            Some(PathBuf::from("/run/user/1000/crabby/spice.sock"))
        );

        let mut registry = loaded;
        assert!(registry.remove("windows-apps").is_ok());
        assert!(registry.remove("windows-apps").is_err());
        assert_eq!(registry.vms.len(), 1);
    }

    #[test]
    fn looking_glass_line_round_trips_and_hostile_lines_skip() {
        let mut registry = VmRegistry::new();
        let mut vm = spec("lg-win");
        vm.looking_glass = Some(LookingGlassVm {
            shm_path: PathBuf::from("/dev/shm/looking-glass"),
            width: 2560,
            height: 1440,
        });
        registry.add(vm).unwrap();
        registry.add(spec("plain")).unwrap();
        let (loaded, skipped) = VmRegistry::parse(&registry.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(
            loaded.get("lg-win").unwrap().looking_glass,
            Some(LookingGlassVm {
                shm_path: PathBuf::from("/dev/shm/looking-glass"),
                width: 2560,
                height: 1440,
            })
        );
        assert!(loaded.get("plain").unwrap().looking_glass.is_none());

        // Duplicate line, ghost VM, and a relative-path line: the
        // first two skip as lines; the relative path makes its
        // spec structurally invalid, so that VM drops on load.
        let text = format!(
            "{}looking-glass\tlg-win\t1920\t1080\t/dev/shm/other\n\
             looking-glass\tghost\t1920\t1080\t/dev/shm/looking-glass\n\
             vm\tbad\twindows\t4\t8192\t64\tnat\t1111\t/vm/bad.qcow2\n\
             looking-glass\tbad\t1920\t1080\trelative/shm\n",
            registry.to_text()
        );
        let (loaded, skipped) = VmRegistry::parse(&text);
        assert_eq!(loaded.vms.len(), 2);
        assert!(loaded.get("bad").is_none());
        assert_eq!(skipped, 3);
        // The first (valid) surface wins; duplicate never overrides.
        assert_eq!(
            loaded
                .get("lg-win")
                .unwrap()
                .looking_glass
                .as_ref()
                .unwrap()
                .width,
            2560
        );
    }

    #[test]
    fn guest_agent_socket_round_trips_and_hostile_is_skipped() {
        let mut registry = VmRegistry::new();
        let mut with_socket = spec("agent-vm");
        with_socket.guest_agent_socket = Some(PathBuf::from("/run/user/1000/crabby-agent.sock"));
        registry.add(with_socket).unwrap();
        registry.add(spec("plain-vm")).unwrap();
        let text = registry.to_text();
        // Socket-less VM keeps the legacy 9-field line shape.
        assert!(text
            .lines()
            .any(|l| l.starts_with("vm\tplain-vm\t") && l.split('\t').count() == 9));
        let (loaded, skipped) = VmRegistry::parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(
            loaded.get("agent-vm").unwrap().guest_agent_socket,
            Some(PathBuf::from("/run/user/1000/crabby-agent.sock"))
        );
        assert_eq!(loaded.get("plain-vm").unwrap().guest_agent_socket, None);
        // Named line, never a 10th vm field (field 10 was also
        // claimed by #396's qmp socket).
        assert!(text.lines().any(
            |l| l.starts_with("guest-agent-socket\tagent-vm\t/run/user/1000/crabby-agent.sock")
        ));
        assert!(text
            .lines()
            .filter(|l| l.starts_with("vm\t"))
            .all(|l| l.split('\t').count() == 9));
        // Hand-edited hostile lines are skipped, never repaired:
        // relative path (structural), duplicate line, ghost VM.
        let hostile = format!(
            "{text}guest-agent-socket\tplain-vm\trelative.sock\n\
             guest-agent-socket\tagent-vm\t/run/user/1000/other.sock\n\
             guest-agent-socket\tghost\t/run/user/1000/g.sock\n"
        );
        let (loaded, skipped) = VmRegistry::parse(&hostile);
        assert_eq!(loaded.vms.len(), 1);
        assert_eq!(skipped, 3);
        assert_eq!(
            loaded.get("agent-vm").unwrap().guest_agent_socket,
            Some(PathBuf::from("/run/user/1000/crabby-agent.sock"))
        );
    }

    #[test]
    fn qmp_socket_round_trips_and_legacy_lines_parse() {
        let mut registry = VmRegistry::new();
        let mut with_qmp = spec("monitored");
        with_qmp.qmp_socket = Some(PathBuf::from("/run/user/1000/qmp.sock"));
        registry.add(with_qmp).unwrap();
        registry.add(spec("plain")).unwrap();
        let (loaded, skipped) = VmRegistry::parse(&registry.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(
            loaded.get("monitored").unwrap().qmp_socket,
            Some(PathBuf::from("/run/user/1000/qmp.sock"))
        );
        assert_eq!(loaded.get("plain").unwrap().qmp_socket, None);

        // Pre-QMP 9-field line still loads, with no monitor.
        let legacy = "vm\told\twindows\t4\t8192\t64\tnat\t1111\t/vm/old.qcow2\n";
        let (loaded, skipped) = VmRegistry::parse(legacy);
        assert_eq!(skipped, 0);
        assert_eq!(loaded.get("old").unwrap().qmp_socket, None);

        // Named line, never a 10th vm field (#399 claimed it too).
        let text = registry.to_text();
        assert!(text
            .lines()
            .any(|l| l.starts_with("qmp-socket\tmonitored\t/run/user/1000/qmp.sock")));
        assert!(text
            .lines()
            .filter(|l| l.starts_with("vm\t"))
            .all(|l| l.split('\t').count() == 9));
        // Hand-edited hostile lines skipped: relative path
        // (structural), duplicate line, ghost VM.
        let hostile = format!(
            "{text}qmp-socket\tplain\trelative.sock\n\
             qmp-socket\tmonitored\t/run/user/1000/other.sock\n\
             qmp-socket\tghost\t/run/user/1000/g.sock\n"
        );
        let (loaded, skipped) = VmRegistry::parse(&hostile);
        assert_eq!(loaded.vms.len(), 1);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn parse_skips_malformed_duplicate_and_invalid_entries() {
        let good = VmRegistry {
            vms: vec![spec("keep")],
        }
        .to_text();
        let text = format!(
            "{good}vm\tkeep\twindows\t4\t8192\t64\tnat\t1111\t/vm/dup.qcow2\n\
             vm\tbroken\twindows\tnope\t8192\t64\tnat\t1111\t/vm/x.qcow2\n\
             share\tghost\tdocs\t1\t9p\t/home/user/Documents\n\
             vm\tgreedy\twindows\t4\t8192\t64\tnat\t1111\t/vm/g.qcow2\n\
             share\tgreedy\troot\t0\t9p\t/etc\n\
             vm\twinfs\twindows\t4\t8192\t64\tnat\t1111\t/vm/w.qcow2\n\
             share\twinfs\tdocs\t1\tvirtiofs\t/home/user/Documents\n\
             nonsense line\n"
        );
        let (registry, skipped) = VmRegistry::parse(&text);
        assert_eq!(registry.vms.len(), 1);
        assert_eq!(registry.vms[0].name, "keep");
        // duplicate, broken numbers, ghost share, greedy spec,
        // winfs spec, nonsense line.
        assert_eq!(skipped, 6);
    }

    #[test]
    fn registry_file_round_trip_and_refusals() {
        let dir = std::env::temp_dir().join(format!("crabby-vmstore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vms.txt");
        let (empty, skipped, existed) = load_vm_registry_file(&path).unwrap();
        assert!(empty.vms.is_empty() && skipped == 0 && !existed);
        assert!(!path.exists(), "load must not create the file");

        let mut registry = VmRegistry::new();
        registry.add(spec("windows-apps")).unwrap();
        save_vm_registry_file(&path, &registry).unwrap();
        let (loaded, skipped, existed) = load_vm_registry_file(&path).unwrap();
        assert!(existed && skipped == 0);
        assert_eq!(loaded.vms.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(save_vm_registry_file(&link, &registry).is_err());
        }
        assert!(save_vm_registry_file(&dir, &registry).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn vfio_lines_round_trip_and_hostile_lines_skip() {
        let mut registry = VmRegistry::new();
        let mut gpu = spec("gpu-vm");
        gpu.vfio_devices = vec![
            PciAddress::parse("01:00.0").unwrap(),
            PciAddress::parse("01:00.1").unwrap(),
        ];
        gpu.vfio_primary_gpu = Some(PciAddress::parse("01:00.0").unwrap());
        registry.add(gpu).unwrap();
        let text = format!(
            "{}vfio-device\tghost\t0000:03:00.0\n\
             vfio-device\tgpu-vm\tnot-an-addr\n\
             vfio-device\tgpu-vm\t0000:01:00.0\n\
             vfio-primary\tgpu-vm\t0000:01:00.1\n",
            registry.to_text()
        );
        let (loaded, skipped) = VmRegistry::parse(&text);
        assert_eq!(skipped, 4, "ghost, bad addr, duplicate, second primary");
        let vm = loaded.get("gpu-vm").unwrap();
        assert_eq!(vm.vfio_devices.len(), 2);
        assert_eq!(
            vm.vfio_primary_gpu,
            Some(PciAddress::parse("01:00.0").unwrap())
        );
        // A primary outside the device list invalidates the spec.
        let text = format!(
            "{}vfio-primary\tkeep\t0000:09:00.0\n",
            VmRegistry {
                vms: vec![spec("keep")]
            }
            .to_text()
        );
        let (loaded, skipped) = VmRegistry::parse(&text);
        assert!(loaded.vms.is_empty() && skipped == 1);
    }

    #[cfg(unix)]
    #[test]
    fn firmware_and_tpm_lines_round_trip_and_hostile_skips() {
        let mut registry = VmRegistry::new();
        let mut win11 = spec("win11");
        win11.firmware = Some(FirmwareSpec {
            code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            vars_path: PathBuf::from("/vm/win11-vars.fd"),
            secure_boot: true,
        });
        win11.tpm_socket = Some(PathBuf::from("/run/user/1000/win11-tpm.sock"));
        registry.add(win11).unwrap();
        let (loaded, skipped) = VmRegistry::parse(&registry.to_text());
        assert_eq!(skipped, 0);
        let vm = loaded.get("win11").unwrap();
        assert_eq!(vm.firmware.as_ref().unwrap().secure_boot, true);
        assert_eq!(
            vm.tpm_socket,
            Some(PathBuf::from("/run/user/1000/win11-tpm.sock"))
        );

        // Ghost + duplicate lines skip; hostile relative firmware
        // path invalidates the assembled spec on re-validation.
        let text = format!(
            "{}firmware\tghost\t1\t/usr/share/OVMF.fd\t/vm/g-vars.fd\n\
             tpm-socket\twin11\t/run/dup.sock\n",
            registry.to_text()
        );
        let (loaded, skipped) = VmRegistry::parse(&text);
        assert_eq!(skipped, 2);
        assert_eq!(loaded.vms.len(), 1);

        let hostile = registry
            .to_text()
            .replace("/usr/share/OVMF/OVMF_CODE_4M.fd", "relative.fd");
        let (loaded, skipped) = VmRegistry::parse(&hostile);
        assert_eq!(loaded.vms.len(), 0);
        assert!(skipped >= 1);
    }
    #[test]
    fn save_revalidates_and_tmp_cleanup_is_identity_checked() {
        let dir = std::env::temp_dir().join(format!("crabby-vmstore-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("vms.txt");

        // Hand-built invalid / duplicate / over-cap registries
        // (pub field bypasses add) refuse at save, writing nothing.
        let mut invalid = VmRegistry::new();
        let mut bad = spec("tiny");
        bad.ram_mib = 512;
        invalid.vms.push(bad);
        assert!(save_vm_registry_file(&target, &invalid).is_err());
        let mut dup = VmRegistry::new();
        dup.vms.push(spec("same"));
        dup.vms.push(spec("same"));
        assert!(save_vm_registry_file(&target, &dup).is_err());
        let mut over = VmRegistry::new();
        for n in 0..=MAX_REGISTERED_VMS {
            over.vms.push(spec(&format!("vm{n}")));
        }
        assert!(save_vm_registry_file(&target, &over).is_err());
        assert!(!target.exists());

        // Non-UTF-8 disk path refused instead of lossy-mangled.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut reg = VmRegistry::new();
            let mut vm = spec("nonutf8");
            vm.disk_path =
                PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff, b'.', b'q']));
            reg.vms.push(vm);
            assert!(save_vm_registry_file(&target, &reg).is_err());
            assert!(!target.exists());
        }

        // Serialized form over the load cap refuses.
        let mut huge = VmRegistry::new();
        let mut vm = spec("huge");
        vm.disk_path = PathBuf::from(format!("/{}.qcow2", "x".repeat(1024 * 1024)));
        huge.vms.push(vm);
        assert!(save_vm_registry_file(&target, &huge).is_err());
        assert!(!target.exists());

        // A pre-existing temp path survives a failed save.
        let tmp = dir.join(format!(".vms.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, b"planted").unwrap();
        let mut reg = VmRegistry::new();
        reg.add(spec("windows-apps")).unwrap();
        assert!(save_vm_registry_file(&target, &reg).is_err());
        assert_eq!(std::fs::read(&tmp).unwrap(), b"planted");
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof31_unknown_escapes_skip_not_rewrite_vm_or_paths() {
        let text = "vm\tbad\\qvm\twindows\t4\t8192\t64\tnat\t1111\t/vm/bad.qcow2\n\
                    vm\tgood\twindows\t4\t8192\t64\tnat\t1111\t/vm/go\\qod.qcow2\n\
                    vm\tkeeper\twindows\t4\t8192\t64\tnat\t1111\t/vm/keeper.qcow2\n\
                    share\tkeeper\tta\\qg\t1\t9p\t/home/u/share\n\
                    spice-socket\tkeeper\t/run/bad\\qsock\n";
        let (registry, skipped) = VmRegistry::parse(text);
        assert_eq!(skipped, 4, "{:?}", registry.vms);
        assert_eq!(registry.vms.len(), 1);
        let keeper = registry.get("keeper").unwrap();
        assert!(keeper.shared_folders.is_empty());
        assert!(keeper.spice_socket.is_none());
    }
}
