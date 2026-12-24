//! crabby-compat CLI: detection, dry-run plans, and the exec
//! harness. `run` / `vm-run` are dry-run by default; only an
//! explicit `--execute` spawns Wine/Proton/QEMU/native code.

use crabby_compat::association::{
    association_status, decide_open, install_association, uninstall_association, AssociationTable,
    OpenDecision,
};
use crabby_compat::daemon::DaemonSupervisor;
use crabby_compat::detection::{classify_windows_binary, detect_runtimes, ProbeRoots};
use crabby_compat::exec::{
    decide_route, execute, host_elf_arch, plan_native_launch, plan_qemu_user_launch,
    plan_vm_launch, plan_wine_launch, probe_tools, sniff_file, ExecMode, Route, Sniffed,
};
use crabby_compat::gaming::{
    gaming_import_to_store, load_profile_store_for_merge, merge_import_into_store,
    parse_gaming_compat, save_merged_profile_store,
};
use crabby_compat::gaming_status::{
    assess as assess_gaming, render as render_gaming_status, resolve_game,
};
use crabby_compat::guest_agent::{
    caps, decode_stream, AgentMessage, AgentSession, ClipboardFormat, FileTransferPolicy,
    MAX_FILE_BYTES,
};
use crabby_compat::guest_agent_client::{run_client_with_files, ClientFileOptions, ClientSession};
use crabby_compat::guest_serve_status::{
    read_serve_status, write_serve_status, GuestServeStatus, ServeFreshness, ServeState,
    ServeStopped,
};
use crabby_compat::guest_transport::{
    serve_session_sequence_with_events, SequenceStop, ServeFileOptions, ServeSequenceEvent,
    ServeWindowControlOptions, WindowControlRequest, DEFAULT_MAX_MESSAGES,
    MAX_WINDOW_CONTROL_REQUESTS,
};
use crabby_compat::image_status::assess_image;
use crabby_compat::launch::{build_launch_plan, LaunchRequest, RuntimeChoice};
use crabby_compat::learn_status::assess_learn_status;
use crabby_compat::learning::{
    classify_failure, load_store_file, program_key, save_store_file, LearningConsent,
};
use crabby_compat::lifecycle::{load_ledger_file, observed_state, save_ledger_file};
use crabby_compat::looking_glass::{
    client_present_in, config_contents, plan_client_spawn, plan_looking_glass, prepare_shm_file,
    shm_size_mib, spawn_client, write_looking_glass_config, LookingGlassRequest,
};
use crabby_compat::media::inspect_iso;
use crabby_compat::prefix::{
    execute_add_drive_mapping, execute_create_prefix, execute_delete_prefix,
    execute_remove_drive_mapping, inspect_prefix, load_registry_file, plan_add_drive_mapping,
    plan_create_prefix, plan_delete_prefix, plan_remove_drive_mapping, register_prefix_path,
    save_registry_file, ManagedPrefix, PrefixArch, PrefixKind, PrefixPlan,
};
use crabby_compat::prefix_drive::{render_managed_drive_list, resolve_managed_prefix};
use crabby_compat::prefix_run::{
    launch_problems, launch_warnings, render_header, resolve_registered_prefix, runtime_choice_for,
};
use crabby_compat::prefix_status::assess_prefix;
use crabby_compat::probe::{plan_version_probe, read_proton_version_file};
use crabby_compat::profile::{
    apply_store, load_profile_store_file, profile_templates, save_profile_store_file,
    CompatSettings, ProfileMatch, ProfileStore,
};
use crabby_compat::profile_status::{
    assess_profile, render_profile_status, DetectedRuntimeSummary, PrefixCheck,
};
use crabby_compat::qmp::{
    parse_message, parse_outbound, Json, PasswordProtocol, QmpCommand, QmpMessage, QmpSession,
};
use crabby_compat::qmp_transport::qmp_exec_unix;
use crabby_compat::spice::{plan_spice, read_ticket_file, SpiceDisplay, SpiceListen, SpiceRequest};
use crabby_compat::spice_client::{
    plan_spice_client, probe_spice_socket, spawn_spice_client, SpiceClientKind, SpiceClientPlan,
    SpiceSocketProbe,
};
use crabby_compat::swtpm::{detect_swtpm, plan_swtpm, SwtpmSpec, SwtpmSupervisor};
use crabby_compat::vfio::{
    execute_vfio_steps, load_prepared_state_with_identity, plan_passthrough, probe_iommu_groups,
    probe_iommu_groups_checked, remove_prepared_state_if_unchanged, restore_steps_for_checked,
    save_prepared_state, PassthroughRequest, PciAddress,
};
use crabby_compat::virtio_serial::{plan_virtio_serial, VirtioSerialRequest};
use crabby_compat::vm::{
    build_vm_plan_with_iommu, detect_qemu, detect_virtiofsd, qemu_bound_socket_problems,
    ClipboardPolicy, FirmwareSpec, GuestOs, HostCaps, LookingGlassVm, SeamlessVmSpec, SharedFolder,
    SharedFolderBackend, VmState,
};
use crabby_compat::vm_clone::{plan_vm_clone, render_vm_clone};
use crabby_compat::vm_disk::{
    probe_vm_disk, render_vm_disk_plan, render_vm_disk_status, resolve_registered_image,
    resolve_registered_snapshot, VmDiskState,
};
use crabby_compat::vm_firmware::{
    firmware_from_spec, init_vars, probe_firmware, render_firmware_plan, render_firmware_status,
    reset_vars,
};
use crabby_compat::vm_resources::{
    assess_resources, probe_host_resources, render_resource_plan, render_resource_status,
};
use crabby_compat::vm_shared::{
    all_ready as shared_all_ready, daemon_argvs, folder_statuses, render_plan,
    render_status as shared_render_status,
};
use crabby_compat::vm_status::{probe_vm_status, SeamState};
use crabby_compat::vm_vfio::{all_ready, render_status, request_from_spec, status_for_spec};
use crabby_compat::vmimage::{
    execute_image_plan, inspect_image, load_image_registry_file, parse_image_size,
    parse_qemu_snapshot_list, plan_clone_image, plan_create_image, plan_resize_image,
    plan_snapshot_create, plan_snapshot_delete, plan_snapshot_revert, reconcile_internal_snapshots,
    register_image_path, save_image_registry_file, valid_snapshot_name,
    validate_backing_chain_detailed, ImageFormat, ImagePlan, Snapshot, SnapshotKind,
};
use crabby_compat::vmstore::{load_vm_registry_file, save_vm_registry_file};
use crabby_compat::{
    esc_display, open_regular_file, open_store_file, plan_profile_copy, read_bounded_text,
    read_head_bytes, render_profile_copy_plan, MAX_TEXT_INPUT_BYTES,
};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Read at most `cap + 1` bytes so a check cap bounds allocation,
/// not just the post-read length. Returns `None` when the file
/// exceeds the cap.
fn read_capped(path: &std::path::Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    // Non-blocking regular-file open: a fifo password/store/
    // transcript path must refuse, not hang the CLI.
    let file = open_regular_file(path)?;
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Read a display ticket from a file (never argv, which is
/// world-readable via /proc). One trailing newline is stripped;
/// the value itself is never printed by callers.
fn read_password_file(path: &str) -> Result<String, String> {
    let bytes = read_capped(std::path::Path::new(path), 4096)
        .map_err(|e| format!("cannot read password file: {e}"))?
        .ok_or("password file over the 4 KiB cap")?;
    let text = String::from_utf8(bytes).map_err(|_| "password file is not valid UTF-8")?;
    Ok(text
        .strip_suffix('\n')
        .map(|t| t.strip_suffix('\r').unwrap_or(t))
        .unwrap_or(&text)
        .to_string())
}

/// Parse `--guest` / `--share-virtiofs tag=/abs/path[:ro]`
/// options shared by vm-plan/vm-run. Returns the remaining
/// positional/flag args untouched, or None on a usage error.
/// Repeated single-value flags and flag-swallowing values are
/// refused, matching the other subcommands.
fn parse_vm_share_options(
    args: &[String],
) -> Option<(
    GuestOs,
    bool,
    Vec<SharedFolder>,
    Option<FirmwareSpec>,
    Option<PathBuf>,
    bool,
    Vec<PciAddress>,
    Option<PciAddress>,
    Option<LookingGlassVm>,
    Option<PathBuf>,
    Option<PathBuf>,
    Option<PathBuf>,
    Vec<String>,
)> {
    let mut guest = GuestOs::Windows;
    let mut guest_seen = false;
    let mut spice_socket: Option<PathBuf> = None;
    let mut folders: Vec<SharedFolder> = Vec::new();
    let mut vfio_devices: Vec<PciAddress> = Vec::new();
    let mut vfio_primary: Option<PciAddress> = None;
    let mut looking_glass: Option<LookingGlassVm> = None;
    let mut guest_agent_socket: Option<PathBuf> = None;
    let mut qmp_socket: Option<PathBuf> = None;
    let mut fw_code: Option<PathBuf> = None;
    let mut fw_vars: Option<PathBuf> = None;
    let mut secure_boot = false;
    let mut tpm_socket: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--guest" => {
                if guest_seen {
                    eprintln!("--guest given twice");
                    return None;
                }
                guest_seen = true;
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("windows") => guest = GuestOs::Windows,
                    Some("linux") => guest = GuestOs::Linux,
                    _ => {
                        eprintln!("--guest needs windows|linux");
                        return None;
                    }
                }
            }
            "--share-virtiofs" => {
                i += 1;
                let Some(value) = args.get(i).filter(|v| !v.starts_with("--")) else {
                    eprintln!("--share-virtiofs needs tag=/abs/path[:ro]");
                    return None;
                };
                let Some((tag, path)) = value.split_once('=') else {
                    eprintln!("--share-virtiofs needs tag=/abs/path[:ro], got {value:?}");
                    return None;
                };
                let (path, read_only) = match path.strip_suffix(":ro") {
                    Some(p) => (p, true),
                    None => (path, false),
                };
                if tag.is_empty() || path.is_empty() {
                    eprintln!("--share-virtiofs needs tag=/abs/path[:ro], got {value:?}");
                    return None;
                }
                folders.push(SharedFolder {
                    host_path: PathBuf::from(path),
                    tag: tag.to_string(),
                    read_only,
                    backend: SharedFolderBackend::Virtiofs,
                });
            }
            "--vfio-device" | "--vfio-primary" => {
                let flag = args[i].clone();
                i += 1;
                let Some(value) = args.get(i).filter(|v| !v.starts_with("--")) else {
                    eprintln!("{flag} needs a PCI address like 0000:01:00.0");
                    return None;
                };
                let addr = match PciAddress::parse(value) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("{flag}: {e}");
                        return None;
                    }
                };
                if flag == "--vfio-primary" {
                    if vfio_primary.is_some() {
                        eprintln!("--vfio-primary given twice");
                        return None;
                    }
                    vfio_primary = Some(addr);
                } else {
                    vfio_devices.push(addr);
                }
            }
            "--looking-glass" => {
                if looking_glass.is_some() {
                    eprintln!("--looking-glass given twice");
                    return None;
                }
                i += 1;
                let Some(value) = args.get(i).filter(|v| !v.starts_with("--")) else {
                    eprintln!("--looking-glass needs WxH:/abs/shm-path");
                    return None;
                };
                let Some((dims, path)) = value.split_once(':') else {
                    eprintln!("--looking-glass needs WxH:/abs/shm-path, got {value:?}");
                    return None;
                };
                let Some((w, h)) = dims.split_once('x') else {
                    eprintln!("--looking-glass needs WxH:/abs/shm-path, got {value:?}");
                    return None;
                };
                let (Ok(width), Ok(height)) = (w.parse(), h.parse()) else {
                    eprintln!("--looking-glass needs numeric WxH, got {value:?}");
                    return None;
                };
                if path.is_empty() {
                    eprintln!("--looking-glass needs WxH:/abs/shm-path, got {value:?}");
                    return None;
                }
                looking_glass = Some(LookingGlassVm {
                    shm_path: PathBuf::from(path),
                    width,
                    height,
                });
            }
            "--qmp-socket" => {
                if qmp_socket.is_some() {
                    eprintln!("--qmp-socket given twice");
                    return None;
                }
                i += 1;
                let Some(value) = args.get(i).filter(|v| !v.starts_with("--")) else {
                    eprintln!("--qmp-socket needs an absolute socket path");
                    return None;
                };
                qmp_socket = Some(PathBuf::from(value));
            }
            "--firmware-code"
            | "--firmware-vars"
            | "--tpm-socket"
            | "--guest-agent-socket"
            | "--spice-socket" => {
                let slot = match args[i].as_str() {
                    "--firmware-code" => &mut fw_code,
                    "--firmware-vars" => &mut fw_vars,
                    "--guest-agent-socket" => &mut guest_agent_socket,
                    "--spice-socket" => &mut spice_socket,
                    _ => &mut tpm_socket,
                };
                if slot.is_some() {
                    eprintln!("{} given twice", args[i]);
                    return None;
                }
                i += 1;
                match args.get(i).filter(|v| !v.starts_with("--")) {
                    Some(v) => *slot = Some(PathBuf::from(v)),
                    None => {
                        eprintln!("{} needs a path", args[i - 1]);
                        return None;
                    }
                }
            }
            "--secure-boot" => {
                if secure_boot {
                    eprintln!("--secure-boot given twice");
                    return None;
                }
                secure_boot = true;
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    let firmware = match (fw_code, fw_vars) {
        (Some(code_path), Some(vars_path)) => Some(FirmwareSpec {
            code_path,
            vars_path,
            secure_boot,
        }),
        (None, None) if !secure_boot => None,
        _ => {
            eprintln!("--firmware-code and --firmware-vars go together; --secure-boot needs both");
            return None;
        }
    };
    let fw_seen = firmware.is_some() || tpm_socket.is_some();
    Some((
        guest,
        guest_seen,
        folders,
        firmware,
        tpm_socket,
        fw_seen,
        vfio_devices,
        vfio_primary,
        looking_glass,
        spice_socket,
        guest_agent_socket,
        qmp_socket,
        rest,
    ))
}

/// Load an explicitly named profile store for `run`/`open
/// --profile-store`. Unlike the registry list commands, a missing
/// file is an error here: the caller asked for these settings, so
/// silently launching without them would be a lie. Reads are
/// capped at 1 MiB and non-UTF-8 is refused; corrupt lines are
/// counted and reported, matching the store parser.
fn load_profile_store_flag(store_path: &std::path::Path) -> Result<(ProfileStore, usize), String> {
    // No-follow non-blocking open (same guard as the profile
    // store file loader): a FIFO/device store refuses instead
    // of blocking, and a symlinked store is not followed, with
    // no stat-then-open swap window.
    let bytes = match open_store_file(
        store_path,
        &format!("profile store {}", store_path.display()),
    )
    .and_then(|file| {
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }) {
        Ok(b) if b.len() as u64 > 1024 * 1024 => None,
        Ok(b) => Some(b),
        Err(e) => {
            return Err(format!(
                "cannot read profile store {}: {e}",
                store_path.display()
            ))
        }
    };
    let bytes = match bytes {
        Some(b) => b,
        None => {
            return Err(format!(
                "profile store {} exceeds the 1 MiB cap",
                store_path.display()
            ))
        }
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("profile store {} is not valid UTF-8", store_path.display()))?;
    Ok(ProfileStore::parse(&text))
}

fn apply_profile_store_flag(
    store_path: &std::path::Path,
    program: &std::path::Path,
    req: &mut LaunchRequest,
) -> Result<(), String> {
    let (store, skipped) = load_profile_store_flag(store_path)?;
    if skipped > 0 {
        println!("  warning: {skipped} corrupt profile-store line(s) skipped");
    }
    for line in apply_store(&store, program, req) {
        println!("{line}");
    }
    Ok(())
}

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  crabby-compat detect\n  crabby-compat plan <program.exe> [--wine|--proton] [--prefix DIR]\n  crabby-compat open <program.exe> [--execute] [--prefix DIR] [--timeout-secs N]  [--profile-store FILE]  (association target; dry run unless --execute, Launch decision only)\n  crabby-compat prefix inspect <dir>\n  crabby-compat prefix plan-create <base> <name> [--proton] [--win32]  (dry-run plan only)\n  crabby-compat prefix plan-delete <dir>  (dry-run plan only; nothing is deleted)\n  crabby-compat prefix delete <dir> [--confirm NAME] [--registry FILE]  (plan only without --confirm NAME, where NAME is the directory's own name; --registry removes the matching entry after deletion)\n  crabby-compat probe-plan [runtime-id-substring]  (argv plan only; not executed)\n  crabby-compat assoc decide <file>\n  crabby-compat image inspect <disk.qcow2>\n  crabby-compat image create <path> <size e.g. 20G> [--format qcow2|raw] [--execute]  (dry run unless --execute; never overwrites)\n  crabby-compat media inspect <install.iso>  (read-only ISO9660 check; nothing downloaded/mounted)\n  crabby-compat image reconcile <registry.txt> <image-id> <snapshot-list.txt> [--write]  (dry run unless --write)\n  crabby-compat profile templates\n  crabby-compat vm-plan [name] [--guest windows|linux] [--share-virtiofs tag=/abs/path[:ro]] [--firmware-code FILE --firmware-vars FILE [--secure-boot]] [--tpm-socket PATH] [--qmp-socket /abs/path.sock] [--guest-agent-socket PATH] [--spice-socket /abs/path.sock] [--looking-glass WxH:/abs/shm-path] [--vfio-device ADDR] [--vfio-primary ADDR]  (dry-run plan)\n  crabby-compat vfio groups [--sysfs-root DIR]\n  crabby-compat vfio plan <pci-addr>... [--primary ADDR] [--romfile ADDR=FILE] [--sysfs-root DIR]  (dry-run plan only; nothing is unbound)\n  crabby-compat vfio prepare <pci-addr>... --state FILE [--primary ADDR] [--sysfs-root DIR] [--execute]  (record original drivers, then bind to vfio-pci; dry run unless --execute)\n  crabby-compat vfio restore --state FILE [--sysfs-root DIR] [--execute]  (rebind recorded original drivers; dry run unless --execute)\n  crabby-compat spice plan [--guest windows|linux] [--port N|--socket PATH] [--display qxl|virtio-gpu] [--ticket PW] [--no-vdagent] [--no-clipboard] [--compression MODE] [--ticket PW|--ticket-file FILE]  (dry-run plan only; nothing is spawned)\n  crabby-compat looking-glass plan [--width N] [--height N] [--refresh N] [--shm PATH] [--spice-port N|--no-spice] [--guest windows|linux]  (dry-run plan only; nothing is created or spawned)\n  crabby-compat tools  (probe wine/qemu binaries; absent = unavailable)\n  crabby-compat run <program> [--execute] [--prefix DIR] [--timeout-secs N] [-- args...] [--profile-store FILE]  (dry run unless --execute)\n  crabby-compat vm-run [name] [--execute] [--disk FILE] [--guest windows|linux] [--share-virtiofs tag=/abs/path[:ro]] [--firmware-code FILE --firmware-vars FILE [--secure-boot]] [--tpm-socket PATH --tpm-state-dir DIR [--swtpm PATH]] [--timeout-secs N] [--tpm-socket PATH] [--qmp-socket /abs/path.sock] [--guest-agent-socket PATH] [--spice-socket /abs/path.sock] [--looking-glass WxH:/abs/shm-path] [--vfio-device ADDR] [--vfio-primary ADDR]  (dry run unless --execute; TPM execute spawns guarded swtpm first)\n  crabby-compat guest-agent check <capture.bin>  (decode + session-validate a captured frame stream; no socket, nothing spawned)\n  crabby-compat gaming import <settings.txt> [--program <exe>] [--store FILE] [--execute]  (dry-run print; nothing written)\n  crabby-compat image snapshot-create <registry.txt> <image-id> <name> --state stopped [--execute]\n  crabby-compat image snapshot-revert <registry.txt> <snapshot-id> --state stopped [--execute]\n  crabby-compat image snapshot-delete <registry.txt> <snapshot-id> --state stopped [--execute]\n  crabby-compat image clone <registry.txt> <image-id> <dest.qcow2> --state stopped [--execute]\n  crabby-compat image resize <registry.txt> <image-id> <gib> --state stopped [--execute]  (grow-only; dry run unless --execute)\n  crabby-compat qmp plan <capabilities|query-status|stop|cont|powerdown|quit|snapshot-save|snapshot-load|snapshot-delete> [tag] [vmstate]  (dry-run encode; no socket)\n  crabby-compat qmp plan set-password spice|vnc --password-file FILE [--keep-connected]  (ticket read from file, printed redacted; dry run)\n  crabby-compat qmp check <transcript.txt>  (validate > sent / < received QMP lines; nothing sent)\n  crabby-compat guest-agent serve <socket-path> [--timeout-secs N] [--max-messages N] [--max-sessions N] [--accept-timeout-secs N] [--file-inbox DIR] [--send-file PATH]... [--file-max-mib N] [--focus-window ID]... [--close-window ID]... [--status-file PATH]  (bind a 0600 Unix socket, serve up to --max-sessions guest-agent sessions, default 1, waiting up to --accept-timeout-secs, default --timeout-secs, for each connection; guest end is the crabby-guest-agent binary; --file-inbox receives guest files, each --send-file is offered to the guest until stored; each --focus-window/--close-window queues one window-control request, decimal non-zero ID, same action+ID twice refused, 64 total, sent once only when window control was negotiated and the window is known open)\n  crabby-compat guest-agent status <status-file> [--require-stamp] [--max-age-secs N]  (strictly parse a serve --status-file snapshot; counts/state only, last-reported not proof of life; --require-stamp refuses unstamped legacy snapshots, --max-age-secs N makes a live snapshot older than N canonical-decimal seconds stale)\n  crabby-compat guest-agent channel-plan [--guest windows|linux] [--socket PATH]  (virtio-serial QEMU fragments; dry-run plan only)\n  crabby-compat qmp exec <socket> <command> [tag] [vmstate] [--execute] [--timeout-secs N]  (set-password spice|vnc needs --password-file FILE [--keep-connected]; ticket never in argv or printed)  (dry run unless --execute; connects to a QMP Unix socket)\n  crabby-compat guest-agent client <socket> [--execute] [--agent NAME] [--caps windows,clipboard,drag,heartbeat,file,window-control] [--window ID:TITLE] [--focus ID] [--focus-clear] [--close ID] [--heartbeat SEQ] [--clipboard-text TEXT] [--drag name,...] [--send-file PATH] [--file-inbox DIR] [--file-max-mib N] [--shutdown REASON] [--wait-secs N] [--timeout-secs N]  (dry run unless --execute; socket must already exist; --send-file offers one file to the host, --file-inbox receives host files)\n  crabby-compat learn show <store.txt>  (consent, counts, exclusions; read-only)\n  crabby-compat learn consent <store.txt> on|off  (explicit opt-in/out; creates the store)\n  crabby-compat learn record-failure <store.txt> <program> <runtime-id> <exit-code|none> [--stderr-file FILE]  (writes only when consent allows)\n  crabby-compat learn record-success <store.txt> <program> <runtime-id>  (writes only when consent allows)\n  crabby-compat learn recommend <store.txt> <program>  (rank detected runtimes from recorded history; read-only)\n  crabby-compat learn forget <store.txt> <program>|--all\n  crabby-compat learn exclude|include <store.txt> <program>\n  crabby-compat learn prune <store.txt> --older-than-days N\n  crabby-compat looking-glass prepare [--width N] [--height N] [--shm PATH] [--execute]  (create the exact-size 0660 shm file; dry run unless --execute, existing path refused)\n  crabby-compat prefix create <base> <name> [--proton] [--win32] [--execute] [--timeout-secs N]  (dry run unless --execute)\n  crabby-compat prefix registry list <registry.txt>  (read-only; never creates the file)\n  crabby-compat prefix registry add <registry.txt> <dir> [--name NAME] [--runtime ID]  (inspect + register; creates nothing)\n  crabby-compat prefix registry remove <registry.txt> <id>  (unregister only; directory untouched)\n  crabby-compat prefix registry orphans <registry.txt>  (registered prefixes gone or no longer prefixes)\n  crabby-compat prefix lifecycle list <ledger.txt>  (read-only; never creates the file)\n  crabby-compat prefix lifecycle register <ledger.txt> <id>  (record a planned prefix; creates nothing)\n  crabby-compat prefix lifecycle remove <ledger.txt> <id>  (forget the record only; directory untouched)\n  crabby-compat prefix lifecycle reconcile <ledger.txt> <registry.txt>  (read-only drift report vs disk)\n  crabby-compat prefix lifecycle adopt <ledger.txt> <registry.txt> [id]  (explicitly record observed state after drift)\n  crabby-compat prefix drive list <prefix-dir>  (read-only dosdevices mappings)\n  crabby-compat prefix drive add <prefix-dir> <letter> <abs-target-dir> [--execute]  (dry run unless --execute; existing entry never replaced)\n  crabby-compat prefix drive remove <prefix-dir> <letter> [--execute]  (dry run unless --execute; unlinks only the symlink, target untouched)\n  crabby-compat image registry list <registry.txt>  (read-only; never creates the file)\n  crabby-compat image registry add <registry.txt> <disk> [--name NAME] [--guest windows|linux]  (inspect + register; creates nothing)\n  crabby-compat image registry remove <registry.txt> <id>  (unregister only; file untouched, refused while snapshots registered)\n  crabby-compat image registry orphans <registry.txt>  (registered images/overlays whose files are gone)\n  crabby-compat vm registry list <registry.txt>  (read-only; never creates the file)\n  crabby-compat vm registry add <registry.txt> <name> --disk FILE [--guest windows|linux] [--vcpus N] [--ram-mib N] [--disk-gib N] [--network nat|host-only|off] [--share tag=/abs/path[:ro]] [--share-virtiofs tag=/abs/path[:ro]] [--no-seamless] [--no-clipboard] [--no-drag] [--no-kvm] [--firmware-code FILE --firmware-vars FILE [--secure-boot]] [--tpm-socket PATH] [--qmp-socket /abs/path.sock] [--guest-agent-socket PATH] [--spice-socket /abs/path.sock] [--looking-glass WxH:/abs/shm-path] [--vfio-device ADDR] [--vfio-primary ADDR]  (validates + registers; creates nothing)\n  crabby-compat vm registry remove <registry.txt> <name>  (unregister only; disk untouched)\n  crabby-compat vm registry show <registry.txt> <name>  (read-only spec + validation)\n  crabby-compat vm control <registry.txt> <name> status|pause|resume|powerdown|quit|snapshot-save|snapshot-load|snapshot-delete [tag] [--execute] [--timeout-secs N]  (managed QMP lifecycle via the saved spec socket; dry run unless --execute)\n  crabby-compat vm guest <registry.txt> <name> plan|status [--status-file PATH [--require-stamp] [--max-age-secs N]]|serve [--execute] [guest-agent serve flags...]  (managed guest-agent channel via the saved spec socket + clipboard policy; plan/status read-only, status --status-file adds last-reported serve counts and its freshness flags apply only with --status-file, serve dry run unless --execute)\n  crabby-compat vm-plan --registry <registry.txt> <name>  (plan a saved spec; dry run)\n  crabby-compat vm-run --registry <registry.txt> <name> [--execute] [--tpm-state-dir DIR [--swtpm PATH]] [--timeout-secs N]  (run a saved spec as-is; dry run unless --execute)\n  crabby-compat assoc status --config-dir DIR  (read-only; creates nothing)\n  crabby-compat assoc install --config-dir DIR [--exec PATH] [--execute]  (dry run unless --execute; exec defaults to this binary)\n  crabby-compat assoc uninstall --config-dir DIR [--execute]  (dry run unless --execute; removes only Crabby's entry/defaults)\n  crabby-compat looking-glass write-config --client-dir DIR --tmpfiles-dir DIR --user NAME [--shm PATH] [--spice-port N|--no-spice] [--execute]  (write client.ini + tmpfiles conf into explicit dirs; dry run unless --execute, differing files refused)\n  crabby-compat profile list <store.txt>  (read-only; never creates the file)\n  crabby-compat profile resolve <store.txt> <program>  (effective settings + provenance; read-only)\n  crabby-compat profile add-template <store.txt> <template-id> [--id ID] [--name NAME]  (copy a template into the store)\n  crabby-compat profile remove <store.txt> <id>  (remove from store only)\n  crabby-compat looking-glass client --client-dir DIR [--client PATH] [--width N] [--height N] [--shm PATH] [--spice-port N|--no-spice] [--timeout-secs N] [--execute]  (spawn the host client; dry run unless --execute, shm/config/binary preflighted)\n  crabby-compat tpm plan|serve --socket PATH --state-dir DIR [--swtpm PATH] [--timeout-secs N] [--execute]  (guarded swtpm supervisor; serve holds the TPM socket for --timeout-secs, dry run unless --execute, state dir kept)\n  crabby-compat spice client --socket PATH [--client remote-viewer|spicy] [--client-bin PATH] [--timeout-secs N] [--execute]  (guarded SPICE client spawn on a unix socket; dry run unless --execute, no ticket in argv)\n  crabby-compat vm display <registry.txt> <name> plan|status|client [--client remote-viewer|spicy] [--client-bin PATH] [--timeout-secs N] [--execute]  (managed SPICE display via the saved spec socket; plan/status read-only, client dry run unless --execute, --execute/--timeout-secs client-only)\n  crabby-compat vm looking-glass <registry.txt> <name> plan|status|client [--client-dir DIR] [--client PATH] [--spice-port N|--no-spice] [--timeout-secs N] [--execute]  (managed Looking Glass bridge via the saved spec shm/resolution; plan/status read-only and take no flags, client dry run unless --execute and --execute needs --client-dir)\n  crabby-compat vm status <registry.txt> <name>  (read-only aggregate probe of every seam the saved spec configures: disk, firmware, QMP/guest-agent/SPICE/TPM sockets, looking-glass shm; metadata only, nothing connected to; exit 0 only when every configured seam is present)\n  crabby-compat vm tpm <registry.txt> <name> plan|status|serve --state-dir DIR [--swtpm PATH] [--timeout-secs N] [--execute]  (managed swtpm via the saved spec socket; plan/status read-only, status takes no flags, plan/serve require --state-dir, serve dry run unless --execute)\n  crabby-compat vm vfio <registry.txt> <name> plan|status|prepare|restore [--sysfs-root DIR] [--state FILE] [--romfile ADDR=FILE]... [--execute]  (managed VFIO passthrough via the saved spec devices; plan/status read-only, prepare/restore need --state and dry run unless --execute)\n  crabby-compat vm shared <registry.txt> <name> plan|status|serve [--virtiofsd PATH] [--timeout-secs N] [--execute]  (managed shared folders via the saved spec; plan/status read-only, serve supervises the virtiofsd daemons and holds them for --timeout-secs, dry run unless --execute, 9p shares are served by QEMU itself)\n  crabby-compat vm disk <registry.txt> <name> plan|status|inspect|snapshot-create <snap>|snapshot-revert <snap>|snapshot-delete <snap>|clone <dest.qcow2>|resize <gib> [--image-registry FILE --state stopped [--execute]]  (managed disk bridge via the saved spec disk path; plan/status/inspect read-only, mutating actions require an exact-path image registry entry, dry run unless --execute)\n  crabby-compat vm network <registry.txt> <name> plan|status  (managed network plan for a registered VM; read-only, status reports the configured mode/exposure — live netdev state is not observable from the registry, nothing is probed)\n  crabby-compat vm firmware <registry.txt> <name> plan|status|init-vars --template FILE [--execute]|reset-vars --template FILE --state stopped [--execute]  (managed OVMF code/vars via the saved spec; plan/status read-only, status exits 1 unless both files are ready, init/reset dry run unless --execute)\n  crabby-compat vm resources <registry.txt> <name> plan|status [--meminfo PATH] [--kvm-path PATH]  (read-only host CPU/RAM/KVM fit report for a saved spec; defaults /proc/meminfo and /dev/kvm, flags inject fixture/operator paths; never opens /dev/kvm, creates nothing; plan always reports, status exits 0 only when the spec fits)\n  crabby-compat prefix status <registry.txt> <id>  (read-only managed-prefix readiness; exit 0 only when ready)\n  crabby-compat prefix drive <registry.txt> <id> list|add <letter> <abs-target-dir> [--execute]|remove <letter> [--execute]  (managed prefix by registry id; dry run unless --execute)\n  crabby-compat prefix run <registry.txt> <id> <program> [--execute|--dry-run] [--timeout-secs N] [--profile-store FILE] [-- args...]  (managed-prefix Wine/Proton launch; dry run unless --execute)\n  crabby-compat image status <registry.txt> <id>  (read-only managed image readiness; inspection only, ready is not proof of boot)\n  crabby-compat profile show <store.txt> <id> [--prefix-registry FILE]  (read-only readiness; exit 0 only when ready; never creates files)\n  crabby-compat vm clone <registry.txt> <name> <new-name> --disk FILE [--strip-unique] [--execute]  (clone a registered spec under a new name and disk; spec only, disk not copied; dry run unless --execute)\n  crabby-compat prefix lifecycle status <ledger.txt> <registry.txt> <id>  (read-only recorded-vs-observed status for one prefix; creates nothing)\n  crabby-compat profile copy <src-store.txt> <id> <dst-store.txt> [--as NEWID] [--execute]  (copy one profile between stores; dry run unless --execute; env values never printed)\n  crabby-compat gaming status <settings.txt> [--game <exe>]  (read-only readiness report; exit 1 when not ready)\n  crabby-compat learn status <store.txt> [--program KEY]  (store consistency + one program's learned state and recommendation; read-only, missing store rc1 and never created, rc0 only when ready)\n  crabby-compat classify <exit-code|none> <stderr text...>"    );
    ExitCode::from(2)
}
fn print_outcome(outcome: &crabby_compat::exec::ExecOutcome) {
    use crabby_compat::exec::ExecOutcome;
    println!("{}", outcome.describe());
    match outcome {
        ExecOutcome::NotRun { notes, .. } => {
            for n in notes {
                println!("  note: {n}");
            }
        }
        ExecOutcome::Completed {
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            notes,
            ..
        }
        | ExecOutcome::TimedOut {
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            notes,
            ..
        } => {
            for n in notes {
                println!("  note: {n}");
            }
            if !stdout.is_empty() {
                println!(
                    "--- stdout{} ---\n{stdout}",
                    if *stdout_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
            }
            if !stderr.is_empty() {
                eprintln!(
                    "--- stderr{} ---\n{stderr}",
                    if *stderr_truncated {
                        " (truncated)"
                    } else {
                        ""
                    }
                );
            }
        }
    }
}

fn outcome_exit_code(outcome: &crabby_compat::exec::ExecOutcome) -> ExitCode {
    use crabby_compat::exec::ExecOutcome;
    match outcome {
        ExecOutcome::NotRun { .. } => ExitCode::SUCCESS,
        ExecOutcome::Completed { exit_code, .. } => match exit_code {
            Some(0) => ExitCode::SUCCESS,
            Some(code) => ExitCode::from(u8::try_from(*code).unwrap_or(1)),
            None => ExitCode::from(1),
        },
        ExecOutcome::TimedOut { .. } => ExitCode::from(124),
    }
}

/// Print a prefix create/delete plan. Plans are dry-run only:
/// nothing here creates, initializes, or deletes a directory.
fn print_prefix_plan(result: Result<PrefixPlan, Vec<String>>) -> ExitCode {
    match result {
        Ok(plan) => {
            println!("path: {}", plan.path.display());
            for step in &plan.steps {
                println!("step: {step}");
            }
            if let Some(argv) = &plan.argv {
                println!("argv (not executed): {}", argv.join(" "));
            }
            for (k, v) in &plan.env {
                println!("env: {k}={v}");
            }
            for w in &plan.warnings {
                println!("warning: {w}");
            }
            println!("dry run: nothing was created, initialized, or deleted");
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            ExitCode::from(1)
        }
    }
}

/// `image snapshot-create|snapshot-revert|snapshot-delete|clone|resize`:
/// build the qemu-img plan from the registry file, print it, and
/// execute only on explicit `--execute`. The CLI has no VM-state
/// source, so the caller must assert `--state stopped` (or
/// `failed`); anything else is refused in-plan, because qemu-img
/// on a live image can corrupt it. On exit 0, snapshot-create /
/// snapshot-delete also update the registry file.
fn image_op(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let op = args[1].as_str();
    let mut positional: Vec<&str> = Vec::new();
    let mut execute_flag = false;
    let mut state = VmState::Starting;
    let mut state_seen = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--execute" => {
                if execute_flag {
                    eprintln!("--execute given twice");
                    return usage();
                }
                execute_flag = true;
            }
            "--state" => {
                if state_seen {
                    eprintln!("--state given twice");
                    return usage();
                }
                state_seen = true;
                let Some(value) = args.get(i + 1) else {
                    return usage();
                };
                state = match value.as_str() {
                    "stopped" => VmState::Stopped,
                    "failed" => VmState::Failed,
                    "starting" => VmState::Starting,
                    "running" => VmState::RunningWindowed,
                    "seamless" => VmState::SeamlessReady,
                    "stopping" => VmState::Stopping,
                    _ => return usage(),
                };
                i += 1;
            }
            flag if flag.starts_with("--") => return usage(),
            value => positional.push(value),
        }
        i += 1;
    }
    let (Some(reg_file), rest) = (positional.first(), &positional[1.min(positional.len())..])
    else {
        return usage();
    };
    let (mut registry, skipped, existed) =
        match load_image_registry_file(std::path::Path::new(reg_file)) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("cannot read registry {reg_file}: {e}");
                return ExitCode::from(1);
            }
        };
    if !existed {
        eprintln!("cannot read registry {reg_file}: does not exist");
        return ExitCode::from(1);
    }
    if skipped > 0 {
        println!("warning: {skipped} registry line(s) skipped as invalid");
    }
    let tools = probe_tools(&roots.path_dirs);
    let Some(qemu_img) = tools.qemu_img.path.as_ref() else {
        eprintln!("{}", tools.qemu_img.describe());
        return ExitCode::from(1);
    };
    let qemu_img = qemu_img.to_string_lossy().into_owned();
    // Registry write-back action, applied only after exit 0.
    enum WriteBack {
        None,
        AddSnapshot(Snapshot),
        RemoveSnapshot(String),
    }
    let mut write_back = WriteBack::None;
    let plan: Result<ImagePlan, Vec<String>> = match (op, rest) {
        ("snapshot-create", [image_id, name]) => {
            let Some(image) = registry.image(image_id).cloned() else {
                eprintln!("image {image_id:?} is not registered");
                return ExitCode::from(1);
            };
            let snap = Snapshot {
                id: format!("qemu-{image_id}-{name}"),
                image_id: image_id.to_string(),
                name: name.to_string(),
                parent: None,
                kind: SnapshotKind::Internal,
                overlay_path: None,
                created_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                description: "created via crabby-compat image snapshot-create".into(),
            };
            let plan = plan_snapshot_create(&image, &snap, state, &qemu_img);
            if plan.is_ok() {
                write_back = WriteBack::AddSnapshot(snap);
            }
            plan
        }
        ("snapshot-revert", [snapshot_id]) => {
            plan_snapshot_revert(&registry, snapshot_id, state, &qemu_img)
        }
        ("snapshot-delete", [snapshot_id]) => {
            let plan = plan_snapshot_delete(&registry, snapshot_id, state, &qemu_img);
            if plan.is_ok() {
                write_back = WriteBack::RemoveSnapshot(snapshot_id.to_string());
            }
            plan
        }
        ("clone", [image_id, dest]) => {
            let Some(image) = registry.image(image_id).cloned() else {
                eprintln!("image {image_id:?} is not registered");
                return ExitCode::from(1);
            };
            plan_clone_image(&image, &PathBuf::from(dest), state, &qemu_img)
        }
        ("resize", [image_id, gib]) => {
            let Some(image) = registry.image(image_id).cloned() else {
                eprintln!("image {image_id:?} is not registered");
                return ExitCode::from(1);
            };
            let Ok(gib) = gib.parse::<u32>() else {
                return usage();
            };
            plan_resize_image(&image, gib, state, &qemu_img)
        }
        _ => return usage(),
    };
    let plan = match plan {
        Ok(plan) => plan,
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            if state != VmState::Stopped && state != VmState::Failed {
                eprintln!("hint: assert the VM is stopped with --state stopped");
            }
            return ExitCode::from(1);
        }
    };
    for step in &plan.steps {
        println!("step: {step}");
    }
    for w in &plan.warnings {
        println!("warning: {w}");
    }
    let mode = if execute_flag {
        ExecMode::Execute
    } else {
        ExecMode::DryRun
    };
    match execute_image_plan(&plan, mode) {
        Ok(outcome) => {
            print_outcome(&outcome);
            let code = outcome_exit_code(&outcome);
            if execute_flag && code == ExitCode::SUCCESS {
                let changed = match write_back {
                    WriteBack::None => false,
                    WriteBack::AddSnapshot(snap) => match registry.add_snapshot(snap) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("warning: snapshot created but registry not updated: {e}");
                            false
                        }
                    },
                    WriteBack::RemoveSnapshot(id) => match registry.remove_snapshot(&id) {
                        Ok(_) => true,
                        Err(e) => {
                            eprintln!("warning: snapshot deleted but registry not updated: {e}");
                            false
                        }
                    },
                };
                if changed {
                    match save_image_registry_file(std::path::Path::new(reg_file), &registry) {
                        Ok(()) => println!("registry updated: {reg_file}"),
                        Err(e) => eprintln!("warning: cannot write registry: {e}"),
                    }
                }
            } else if !execute_flag {
                println!("dry run: nothing executed (pass --execute to run qemu-img)");
            }
            code
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// `--file-max-mib N` value -> byte cap. Bounded by the
/// protocol hard ceiling (`MAX_FILE_BYTES`, 512 MiB): a
/// larger request is a usage error, never silently clamped.
fn parse_file_max_mib(v: &str) -> Option<u64> {
    let mib: u64 = v.parse().ok()?;
    if mib == 0 || mib > MAX_FILE_BYTES / (1024 * 1024) {
        return None;
    }
    Some(mib * 1024 * 1024)
}

/// `--caps a,b,c` value -> capability bitmask. Unknown or
/// repeated tokens refuse; an empty list refuses.
fn parse_caps_list(v: &str) -> Option<u32> {
    let mut offered = 0u32;
    for name in v.split(',') {
        let bit = match name {
            "windows" => caps::WINDOWS,
            "clipboard" => caps::CLIPBOARD,
            "drag" => caps::DRAG_DROP,
            "heartbeat" => caps::HEARTBEAT,
            "file" => caps::FILE_TRANSFER,
            "window-control" => caps::WINDOW_CONTROL,
            _ => return None,
        };
        if offered & bit != 0 {
            return None;
        }
        offered |= bit;
    }
    (offered != 0).then_some(offered)
}

/// One `--focus-window ID` / `--close-window ID` value ->
/// the queued request, or `None` for a usage error. The id
/// is strict decimal (digits only, so `+5`, `0x10`, and
/// `-1` refuse), a non-zero `u32`; the same action for the
/// same id twice refuses (focus-then-close is fine), and
/// the queue is capped at [`MAX_WINDOW_CONTROL_REQUESTS`]
/// total. Serve-side only: the guest-side `guest-agent
/// client` does not accept these flags.
fn parse_window_control_request(
    flag: &str,
    raw: &str,
    queued: &[WindowControlRequest],
) -> Option<WindowControlRequest> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = raw.parse().ok()?;
    if id == 0 || queued.len() >= MAX_WINDOW_CONTROL_REQUESTS {
        return None;
    }
    let request = match flag {
        "--focus-window" => WindowControlRequest::Focus(id),
        "--close-window" => WindowControlRequest::Close(id),
        _ => return None,
    };
    if queued.contains(&request) {
        return None;
    }
    Some(request)
}

/// `guest-agent serve <socket-path> [--timeout-secs N]
/// [--max-messages N] [--max-sessions N]
/// [--accept-timeout-secs N] [--file-inbox DIR]
/// [--send-file PATH]... [--file-max-mib N]
/// [--focus-window ID]... [--close-window ID]...`: bind a 0600
/// Unix socket and serve guest-agent sessions over it — the
/// host end of the channel a virtio-serial/vdagent link
/// presents. `--max-sessions` (1..=10000, default 1, so the
/// default is the old one-session serve) bounds how many
/// sequential sessions are served, each on a fresh
/// connection with fresh session state, so the host
/// survives a guest reboot or snapshot revert that drops
/// and re-dials the channel; a session error does not stop
/// later sessions. Each connection wait is bounded by
/// `--accept-timeout-secs` (1..=86400, defaulting to the
/// `--timeout-secs` value); when a wait times out the
/// serve ends. File transfer is opt-in per direction:
/// `--file-inbox` receives guest files into that existing
/// directory, each `--send-file` is offered host -> guest
/// and re-offered on later sessions until the guest
/// confirms it stored (so an interrupted transfer can
/// resume on the next connection); with neither, the file
/// cap is not enabled. Each `--focus-window`/`--close-window`
/// queues one host -> guest window-control request (strict
/// decimal non-zero id, same action+id twice refused, 64
/// total at most), sent once after the handshake only when
/// the guest negotiated window control and the window is
/// known open; never-sent requests are re-offered on later
/// sessions, sent ones never are. `--status-file PATH`
/// additionally rewrites a counts-only status snapshot
/// (atomic 0600, strict format, see `guest_serve_status`)
/// on listen, each session start/end, and at the end, for
/// shell/UI consumers; read it with `guest-agent status`.
/// Output reports counts
/// only, never window titles. Exit is success iff at least one
/// session completed cleanly. The socket file is removed
/// on exit; an existing path is refused.
/// Parsed `guest-agent serve` flags, shared by the raw
/// `guest-agent serve <socket-path>` command and the managed
/// `vm guest <registry> <name> serve` bridge so both enforce
/// identical strict-args rules.
#[derive(Clone, Debug)]
struct GuestServeOptions {
    timeout_secs: u64,
    max_messages: usize,
    max_sessions: usize,
    accept_timeout_secs: u64,
    file_options: ServeFileOptions,
    window_control_options: ServeWindowControlOptions,
    status_file: Option<PathBuf>,
}

/// Parse serve flags (everything after the socket path /
/// after `serve`). `None` is a usage error (rc2 at the
/// caller). `--execute` is only accepted when
/// `allow_execute` (the `vm guest` bridge, dry-run by
/// default like `vm control`); the raw serve command binds
/// immediately and refuses it.
fn parse_guest_serve_flags(
    args: &[String],
    allow_execute: bool,
) -> Option<(GuestServeOptions, bool)> {
    let mut timeout_secs: u64 = 30;
    let mut max_messages = DEFAULT_MAX_MESSAGES;
    let mut max_sessions: usize = 1;
    let mut accept_timeout_secs: Option<u64> = None;
    let mut file_inbox: Option<PathBuf> = None;
    let mut send_files: Vec<PathBuf> = Vec::new();
    let mut file_max_bytes: Option<u64> = None;
    let mut window_control_requests: Vec<WindowControlRequest> = Vec::new();
    let mut status_file: Option<PathBuf> = None;
    let mut execute = false;
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--execute" {
            if !allow_execute || execute {
                eprintln!("--execute given twice or not accepted here");
                return None;
            }
            execute = true;
            i += 1;
            continue;
        }
        // --send-file and the window-control flags are the
        // repeatable flags; every other flag given twice
        // refuses. (Repeated window-control action+id pairs
        // refuse in parse_window_control_request.)
        if !matches!(
            args[i].as_str(),
            "--send-file" | "--focus-window" | "--close-window"
        ) {
            if seen.contains(&args[i].as_str()) {
                eprintln!("{} given twice", args[i]);
                return None;
            }
            seen.push(args[i].as_str());
        }
        let raw = args.get(i + 1).filter(|v| !v.starts_with("--"));
        match (args[i].as_str(), raw) {
            ("--timeout-secs", Some(v)) => match v.parse::<u64>() {
                Ok(n) if (1..=3600).contains(&n) => timeout_secs = n,
                _ => return None,
            },
            ("--max-messages", Some(v)) => match v.parse::<u64>() {
                Ok(n) if (1..=10_000_000).contains(&n) => max_messages = n as usize,
                _ => return None,
            },
            ("--max-sessions", Some(v)) => match v.parse::<u64>() {
                Ok(n) if (1..=10_000).contains(&n) => max_sessions = n as usize,
                _ => return None,
            },
            ("--accept-timeout-secs", Some(v)) => match v.parse::<u64>() {
                Ok(n) if (1..=86_400).contains(&n) => accept_timeout_secs = Some(n),
                _ => return None,
            },
            ("--file-inbox", Some(v)) => file_inbox = Some(PathBuf::from(v)),
            ("--status-file", Some(v)) => status_file = Some(PathBuf::from(v)),
            ("--send-file", Some(v)) => {
                let path = PathBuf::from(v);
                if send_files.contains(&path) {
                    eprintln!("--send-file {} given twice", path.display());
                    return None;
                }
                send_files.push(path);
            }
            ("--file-max-mib", Some(v)) => match parse_file_max_mib(v) {
                Some(n) => file_max_bytes = Some(n),
                None => return None,
            },
            ("--focus-window", Some(v)) | ("--close-window", Some(v)) => {
                match parse_window_control_request(&args[i], v, &window_control_requests) {
                    Some(request) => window_control_requests.push(request),
                    None => return None,
                }
            }
            _ => return None,
        }
        i += 2;
    }
    if file_max_bytes.is_some() && file_inbox.is_none() && send_files.is_empty() {
        eprintln!("--file-max-mib needs --file-inbox and/or --send-file");
        return None;
    }
    // The accept wait defaults to the io timeout unless the
    // operator set it explicitly (a guest reboot can take
    // far longer than one frame wait).
    let accept_timeout_secs = accept_timeout_secs.unwrap_or(timeout_secs);
    let file_options = if file_inbox.is_some() || !send_files.is_empty() {
        ServeFileOptions {
            policy: FileTransferPolicy {
                enabled: true,
                host_to_guest: !send_files.is_empty(),
                guest_to_host: file_inbox.is_some(),
                max_file_bytes: file_max_bytes.unwrap_or(MAX_FILE_BYTES),
                max_concurrent: 4,
            },
            inbox: file_inbox,
            send_files,
        }
    } else {
        ServeFileOptions::default()
    };
    Some((
        GuestServeOptions {
            timeout_secs,
            max_messages,
            max_sessions,
            accept_timeout_secs,
            file_options,
            window_control_options: ServeWindowControlOptions {
                requests: window_control_requests,
            },
            status_file,
        },
        execute,
    ))
}

fn guest_agent_serve(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        return usage();
    };
    if path.starts_with("--") {
        return usage();
    }
    let Some((options, _)) = parse_guest_serve_flags(&args[1..], false) else {
        return usage();
    };
    // The raw command has no saved spec, so the clipboard
    // policy is the default spec's (shared clipboard on).
    // `vm guest serve` derives it from the registered spec
    // instead, honouring --no-clipboard.
    let policy = ClipboardPolicy::from_spec(&SeamlessVmSpec::windows_default(
        "serve",
        PathBuf::from("serve.qcow2"),
    ));
    run_guest_serve(std::path::Path::new(path), &options, &policy)
}

/// Print one parsed serve `--status-file` snapshot. Counts
/// and state only. A v2 snapshot's stamp proves the writer
/// and socket identity at publish time and (via the
/// freshness verdict) writer liveness now, but it is still
/// not a heartbeat: the counts are last-reported state and
/// nothing here proves a guest is attached. A legacy v1
/// snapshot carries no stamp, so its freshness is unknown;
/// accepting one is a migration window, and
/// `--require-stamp` refuses unstamped snapshots. The
/// snapshot age is advisory unless `max_age_secs` is given,
/// in which case a live snapshot older than it is
/// `stale-age`; a stamp ahead of the reader's clock beyond
/// tolerance is `clock-skew`, not proof of life. `socket`
/// is the guest-agent socket path when the caller knows it
/// (`vm guest status`), so socket identity can be checked;
/// `guest-agent status` passes `None`. A stamped snapshot
/// with no bound socket identity says so when a socket
/// path is known: that identity was not verified. Returns
/// the freshness verdict for the caller's exit-code rule.
/// Shared by `guest-agent status` and `vm guest ... status
/// --status-file PATH`.
fn print_serve_status(
    status: &GuestServeStatus,
    socket: Option<&std::path::Path>,
    max_age_secs: Option<u64>,
) -> ServeFreshness {
    println!("state: {}", status.state.token());
    println!("stopped: {}", status.stopped.token());
    println!(
        "sessions: {} started, {} clean, {} failed",
        status.sessions_started, status.sessions_clean, status.sessions_failed
    );
    println!(
        "messages {}, peak {} window(s), files received {}, sent {}, aborted {}, retained for resume {}",
        status.messages,
        status.peak_windows,
        status.files_received,
        status.files_sent,
        status.files_aborted,
        status.files_retained_for_resume
    );
    println!(
        "window control sent {}, unsent {}",
        status.window_control_sent, status.window_control_unsent
    );
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let freshness = status.freshness_at(now_epoch_secs, socket, max_age_secs);
    match freshness {
        ServeFreshness::Legacy => {
            println!(
                "freshness: legacy snapshot (no writer stamp; freshness unknown; \
                 legacy v1 acceptance is a migration window, and --require-stamp \
                 refuses unstamped snapshots)"
            );
            println!("note: last-reported snapshot; not proof the serve process is alive");
        }
        ServeFreshness::Live { age_secs } => {
            println!(
                "freshness: live (writer pid {}, snapshot age {}s)",
                status.writer_pid, age_secs
            );
            println!(
                "note: last-reported snapshot; the stamp proves writer/socket \
                 identity at publish and writer liveness now, still not a \
                 heartbeat or proof a guest is attached"
            );
            if max_age_secs.is_none() {
                println!("note: snapshot age is advisory unless --max-age-secs is given");
            }
        }
        ServeFreshness::WriterGone { age_secs } => {
            println!(
                "freshness: writer-gone (writer pid {}, snapshot age {}s)",
                status.writer_pid, age_secs
            );
            println!(
                "note: last-reported snapshot; the stamped writer is gone, so \
                 a live state here is stale, not proof of life"
            );
        }
        ServeFreshness::SocketMismatch { age_secs } => {
            println!(
                "freshness: socket-mismatch (writer pid {}, snapshot age {}s)",
                status.writer_pid, age_secs
            );
            println!(
                "note: last-reported snapshot; the socket now at the path is \
                 not the one the writer bound, so a live state here is \
                 stale, not proof of life"
            );
        }
        ServeFreshness::ClockSkew { ahead_secs } => {
            println!(
                "freshness: clock-skew (writer pid {}, stamp ahead of reader \
                 clock by {}s)",
                status.writer_pid, ahead_secs
            );
            println!(
                "note: last-reported snapshot; a stamp ahead of the reader \
                 clock is clock skew, not proof of life"
            );
        }
        ServeFreshness::StaleAge { age_secs } => {
            println!(
                "freshness: stale-age (writer pid {}, snapshot age {}s)",
                status.writer_pid, age_secs
            );
            match max_age_secs {
                Some(max) => println!(
                    "note: last-reported snapshot; age {}s exceeds \
                     --max-age-secs {}, so a live state here is stale, not \
                     proof of life",
                    age_secs, max
                ),
                None => println!(
                    "note: last-reported snapshot; age {}s exceeds the \
                     maximum age given, so a live state here is stale, not \
                     proof of life",
                    age_secs
                ),
            }
        }
    }
    if status.is_stamped() && !status.identity_bound() && socket.is_some() {
        println!("note: socket identity is unbound in the snapshot and was not verified");
    }
    freshness
}

/// `guest-agent status <status-file> [--require-stamp]
/// [--max-age-secs N]`: strictly parse a serve
/// `--status-file` snapshot and print it. Exit 1 when the
/// snapshot claims a live state (listening/serving) while
/// its freshness verdict is stale (writer gone, socket
/// mismatch, clock skew, or older than `--max-age-secs`),
/// and exit 1 under `--require-stamp` for an unstamped
/// (legacy) snapshot in any state; a terminal snapshot
/// keeps exit 0 even when its stamp is old or its writer
/// is gone, and without `--require-stamp` legacy keeps the
/// old exit-0 behaviour. Corrupt or missing snapshots are
/// refused with exit 1; malformed flags are usage, exit 2.
fn guest_agent_status(args: &[String]) -> ExitCode {
    let Some((path, rest)) = args.split_first() else {
        return usage();
    };
    if path.is_empty() || path.starts_with("--") {
        return usage();
    }
    let Some((require_stamp, max_age_secs)) = parse_status_freshness_flags(rest) else {
        return usage();
    };
    match read_serve_status(std::path::Path::new(path)) {
        Ok(status) => {
            let freshness = print_serve_status(&status, None, max_age_secs);
            let live = matches!(status.state, ServeState::Listening | ServeState::Serving);
            if require_stamp && freshness == ServeFreshness::Legacy {
                println!(
                    "note: --require-stamp refuses unstamped (legacy) snapshots; \
                     this snapshot carries no writer stamp"
                );
                ExitCode::from(1)
            } else if live && freshness_is_stale(freshness) {
                println!(
                    "note: stale: snapshot reports {} but its freshness \
                     verdict ({}) proves it is no longer live as reported",
                    status.state.token(),
                    freshness.token()
                );
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("refused: {e}");
            ExitCode::from(1)
        }
    }
}

/// Bind `path` (0600, existing path refused) and serve
/// guest-agent sessions per `options` under `policy`.
/// Shared by `guest-agent serve` and `vm guest serve`.
fn run_guest_serve(
    path: &std::path::Path,
    options: &GuestServeOptions,
    policy: &ClipboardPolicy,
) -> ExitCode {
    let GuestServeOptions {
        timeout_secs,
        max_messages,
        max_sessions,
        accept_timeout_secs,
        file_options,
        window_control_options,
        status_file,
    } = options.clone();
    #[cfg(unix)]
    {
        use crabby_compat::guest_transport::{
            bind_guest_socket, guest_socket_identity, remove_guest_socket_if_unchanged,
        };
        let path = path.to_path_buf();
        // Counts-only status seam (opt-in): published on
        // listen, each session start/end, and at the end.
        // The initial publish is part of starting: if the
        // operator asked for the seam and it cannot be
        // written, serving without it would be a silent lie,
        // so refuse. Later publish failures warn, are
        // remembered, and fail the run's exit code, but do
        // not kill a live guest session.
        let status = std::rc::Rc::new(std::cell::RefCell::new(GuestServeStatus::default()));
        let status_write_failed = std::rc::Rc::new(std::cell::Cell::new(false));
        // Every publish stamps first (writer pid, publish
        // time, socket dev/ino) so readers can tell a live
        // serve from a stale snapshot; `socket` is `None`
        // only for the bind-error publish, where no socket
        // was ever bound. The initial publish happens after
        // bind, so its socket identity is real.
        let publish = |status: &GuestServeStatus, socket: Option<&std::path::Path>| -> bool {
            match &status_file {
                None => true,
                Some(file) => {
                    let mut stamped = *status;
                    stamped.stamp(socket);
                    match write_serve_status(file, &stamped) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("warning: cannot publish serve status: {e}");
                            false
                        }
                    }
                }
            }
        };
        let listener = match bind_guest_socket(&path) {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("refused: {e}");
                let mut failed = GuestServeStatus::default();
                failed.state = ServeState::Failed;
                failed.stopped = ServeStopped::BindError;
                let _ = publish(&failed, None);
                return ExitCode::from(1);
            }
        };
        // Pin the bound socket's identity: removal at the
        // end of a long serve must not delete a foreign
        // socket swapped onto the path in between.
        let socket_identity = guest_socket_identity(&path);
        if !publish(&status.borrow(), Some(&path)) {
            remove_guest_socket_if_unchanged(&path, socket_identity);
            eprintln!("refused: --status-file seam is not writable; not serving without it");
            return ExitCode::from(1);
        }
        if let Some(file) = &status_file {
            println!("status file: {}", file.display());
        }
        println!(
            "listening on {} (max {max_sessions} session(s), {timeout_secs}s io timeout, {accept_timeout_secs}s accept timeout)",
            path.display()
        );
        if let Some(inbox) = &file_options.inbox {
            println!("file inbox: {}", inbox.display());
        }
        for send in &file_options.send_files {
            println!("file to offer: {}", send.display());
        }
        if !window_control_options.requests.is_empty() {
            // Counts only, never window titles.
            let focus = window_control_options
                .requests
                .iter()
                .filter(|r| matches!(r, WindowControlRequest::Focus(_)))
                .count();
            let close = window_control_options.requests.len() - focus;
            println!("window control queued: {focus} focus, {close} close request(s)");
        }
        // Poll a nonblocking listener so each connection wait
        // has its own accept deadline; a blocking accept has
        // no timeout knob. On deadline the accept closure
        // returns Ok(None) and the sequence stops.
        let code = match listener.set_nonblocking(true) {
            Err(e) => {
                eprintln!("refused: cannot set listener nonblocking: {e}");
                let mut failed = *status.borrow();
                failed.state = ServeState::Failed;
                failed.stopped = ServeStopped::AcceptError;
                let _ = publish(&failed, Some(&path));
                ExitCode::from(1)
            }
            Ok(()) => {
                let accept = move || -> Result<
                    Option<(
                        std::os::unix::net::UnixStream,
                        std::os::unix::net::UnixStream,
                    )>,
                    String,
                > {
                    let deadline = std::time::Instant::now()
                        + std::time::Duration::from_secs(accept_timeout_secs);
                    loop {
                        match listener.accept() {
                            Ok((sock, _)) => {
                                // Do not rely on whether the
                                // accepted socket inherits the
                                // listener's nonblocking flag:
                                // session io is blocking with
                                // read/write timeouts.
                                sock.set_nonblocking(false).map_err(|e| {
                                    format!("cannot set socket blocking: {e}")
                                })?;
                                let timeout =
                                    Some(std::time::Duration::from_secs(timeout_secs));
                                let _ = sock.set_read_timeout(timeout);
                                let _ = sock.set_write_timeout(timeout);
                                let reader = sock
                                    .try_clone()
                                    .map_err(|e| format!("cannot clone socket: {e}"))?;
                                return Ok(Some((reader, sock)));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                let remaining =
                                    deadline.saturating_duration_since(std::time::Instant::now());
                                if remaining.is_zero() {
                                    return Ok(None);
                                }
                                std::thread::sleep(
                                    remaining.min(std::time::Duration::from_millis(50)),
                                );
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                                if std::time::Instant::now() >= deadline {
                                    return Ok(None);
                                }
                            }
                            Err(e) => return Err(format!("accept failed: {e}")),
                        }
                    }
                };
                let mut on_session_message = move |session: usize, msg: &AgentMessage| {
                    if max_sessions > 1 {
                        println!("session {}: {}", session + 1, msg.describe());
                    } else {
                        println!("{}", msg.describe());
                    }
                };
                let event_status = std::rc::Rc::clone(&status);
                let event_failed = std::rc::Rc::clone(&status_write_failed);
                let event_file = status_file.clone();
                let event_socket = path.clone();
                let mut on_event = move |event: ServeSequenceEvent<'_>| {
                    let mut current = event_status.borrow_mut();
                    match event {
                        ServeSequenceEvent::SessionStarted { .. } => {
                            current.sessions_started = current.sessions_started.saturating_add(1);
                            current.state = ServeState::Serving;
                        }
                        ServeSequenceEvent::SessionEnded { result, .. } => {
                            match result {
                                Ok(report) => current.record_session(report),
                                Err(_) => current.record_failed_session(),
                            }
                            current.state = ServeState::Listening;
                        }
                    }
                    if let Some(file) = &event_file {
                        let mut stamped = *current;
                        stamped.stamp(Some(&event_socket));
                        if let Err(e) = write_serve_status(file, &stamped) {
                            eprintln!("warning: cannot publish serve status: {e}");
                            event_failed.set(true);
                        }
                    }
                };
                match serve_session_sequence_with_events(
                    accept,
                    max_sessions,
                    policy,
                    &file_options,
                    &window_control_options,
                    max_messages,
                    &mut on_session_message,
                    &mut on_event,
                ) {
                    Ok(sequence) => {
                        let total = sequence.sessions.len();
                        let mut clean = 0usize;
                        for (index, session) in sequence.sessions.iter().enumerate() {
                            // Single-session output keeps its
                            // old unprefixed shape.
                            let prefix = if max_sessions > 1 {
                                format!("session {}: ", index + 1)
                            } else {
                                String::new()
                            };
                            match session {
                                Ok(report) => {
                                    clean += 1;
                                    for name in &report.files_received {
                                        println!("{prefix}file received: {name}");
                                    }
                                    for name in &report.files_sent {
                                        println!("{prefix}file sent: {name}");
                                    }
                                    for (name, offset) in &report.files_sent_resumed_from {
                                        println!(
                                            "{prefix}file sent resumed from byte {offset}: {name}"
                                        );
                                    }
                                    for (name, retained, size) in &report.files_retained_for_resume
                                    {
                                        println!(
                                            "{prefix}file retained for resume, not stored: {name} ({retained} of {size} bytes)"
                                        );
                                    }
                                    // Window-control counts only,
                                    // and only when requests were
                                    // queued, so the plain serve
                                    // line keeps its old shape.
                                    let window_control_counts =
                                        if window_control_options.requests.is_empty() {
                                            String::new()
                                        } else {
                                            format!(
                                                ", window control sent {}, unsent {}",
                                                report.window_control_sent,
                                                report.window_control_unsent
                                            )
                                        };
                                    println!(
                                        "{prefix}ok: {} frame(s), caps 0x{:08x}, peak {} window(s), clean close {}, files received {}, sent {}, aborted {}{}",
                                        report.messages,
                                        report.negotiated_caps,
                                        report.peak_windows,
                                        report.clean_close,
                                        report.files_received.len(),
                                        report.files_sent.len(),
                                        report.files_aborted,
                                        window_control_counts
                                    );
                                }
                                Err(e) => eprintln!("{prefix}refused: {e}"),
                            }
                        }
                        let stopped = match sequence.stopped {
                            SequenceStop::MaxSessions => "max-sessions",
                            SequenceStop::NoMoreConnections => "accept-timeout",
                        };
                        println!("ok: {clean}/{total} session(s) clean, stopped: {stopped}");
                        let mut final_status = *status.borrow();
                        final_status.state = ServeState::Ended;
                        final_status.stopped = match sequence.stopped {
                            SequenceStop::MaxSessions => ServeStopped::MaxSessions,
                            SequenceStop::NoMoreConnections => ServeStopped::AcceptTimeout,
                        };
                        if !publish(&final_status, Some(&path)) {
                            status_write_failed.set(true);
                        }
                        if status_write_failed.get() {
                            eprintln!("refused: serve status seam could not be kept up to date");
                            ExitCode::from(1)
                        } else if clean > 0 {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        }
                    }
                    Err(e) => {
                        eprintln!("refused: {e}");
                        let mut final_status = *status.borrow();
                        final_status.state = ServeState::Failed;
                        final_status.stopped = ServeStopped::AcceptError;
                        let _ = publish(&final_status, Some(&path));
                        ExitCode::from(1)
                    }
                }
            }
        };
        remove_guest_socket_if_unchanged(&path, socket_identity);
        code
    }
    #[cfg(not(unix))]
    {
        let _ = (
            timeout_secs,
            max_messages,
            max_sessions,
            accept_timeout_secs,
            &file_options,
            &window_control_options,
            &status_file,
            policy,
        );
        eprintln!("refused: guest-agent serve needs a Unix socket host");
        ExitCode::from(1)
    }
}

/// Failure-learning store CLI. Recording is consent-gated by the
/// store itself: with consent off (the default for a fresh or
/// missing store) record-* writes nothing and exits 1 saying so,
/// never claiming learning happened. Read-only subcommands never
/// create the file.
fn learn_cmd(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return usage();
    };
    let Some(store_path) = args.get(2) else {
        return usage();
    };
    // Validate subcommand + arity + value shapes before
    // touching the store file, so a malformed invocation never
    // opens it (same rule as profile_cli).
    // `status` is the strict bridge: its store path and
    // --program value shapes are validated here, before the
    // file is opened, so every malformed form is rc2 against
    // even a nonexistent store.
    let status_args_ok = !store_path.is_empty()
        && !store_path.chars().any(char::is_control)
        && (args.len() == 3
            || (args.len() == 5
                && args[3] == "--program"
                && !args[4].is_empty()
                && !args[4].starts_with("--")
                && !args[4].chars().any(char::is_control)
                && matches!(
                    program_key(std::path::Path::new(&args[4])).as_str(),
                    key if !key.is_empty() && key != "." && key != ".."
                )));
    let arity_ok = match sub {
        "show" => args.len() == 3,
        "status" => status_args_ok,
        "consent" => args.len() == 4 && matches!(args[3].as_str(), "on" | "off"),
        "record-failure" => {
            (args.len() == 6 || (args.len() == 8 && args[6] == "--stderr-file"))
                && (args[5] == "none" || args[5].parse::<i32>().is_ok())
        }
        "record-success" => args.len() == 5,
        "recommend" | "forget" | "exclude" | "include" => args.len() == 4,
        "prune" => {
            args.len() == 5
                && args[3] == "--older-than-days"
                && args[4].parse::<i64>().is_ok_and(|d| d >= 0)
        }
        _ => false,
    };
    if !arity_ok {
        return usage();
    }
    let store_path = std::path::Path::new(store_path);
    let (mut store, skipped, existed) = match load_store_file(store_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("learn: cannot load {}: {e}", store_path.display());
            return ExitCode::FAILURE;
        }
    };
    if skipped > 0 {
        eprintln!("learn: skipped {skipped} corrupt store line(s)");
    }
    let save = |store: &crabby_compat::learning::FailureStore| -> ExitCode {
        match save_store_file(store_path, store) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("learn: cannot save {}: {e}", store_path.display());
                ExitCode::FAILURE
            }
        }
    };
    match sub {
        "show" if args.len() == 3 => {
            if !existed {
                println!(
                    "no store at {} yet (consent would be off)",
                    store_path.display()
                );
                return ExitCode::SUCCESS;
            }
            println!("consent: {}", store.consent().label());
            println!("failure records: {}", store.records().len());
            println!("success entries: {}", store.success_entries());
            for key in store.excluded_programs() {
                println!("excluded: {key}");
            }
            ExitCode::SUCCESS
        }
        "status" if args.len() == 3 || args.len() == 5 => {
            // Unlike `show`, a missing store is rc1 here: status
            // assesses an existing store, and a typo'd path must
            // not read as a clean bill of health. Never created.
            if !existed {
                eprintln!(
                    "learn status: no store at {}; check the path, or create one \
                     with `learn consent {} on`",
                    store_path.display(),
                    store_path.display()
                );
                return ExitCode::FAILURE;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let program = (args.len() == 5).then(|| std::path::Path::new(&args[4]));
            let status = assess_learn_status(&store, now, skipped, program);
            // Recommendation summary only for a known program;
            // an unknown one is already a problem in the report.
            let recommendation = match (program, &status.program) {
                (Some(path), Some(resolved)) if resolved.known => {
                    Some(store.recommend(path, &detect_runtimes(roots)))
                }
                _ => None,
            };
            print!("{}", status.render(recommendation.as_ref()));
            if status.ready() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "consent" if args.len() == 4 => {
            let consent = match args[3].as_str() {
                "on" => LearningConsent::On,
                "off" => LearningConsent::Off,
                _ => return usage(),
            };
            store.set_consent(consent);
            let code = save(&store);
            if code == ExitCode::SUCCESS {
                println!("consent: {}", consent.label());
            }
            code
        }
        "record-failure" if args.len() == 6 || args.len() == 8 => {
            let program = std::path::Path::new(&args[3]);
            let exit_code = if args[5] == "none" {
                None
            } else {
                match args[5].parse::<i32>() {
                    Ok(c) => Some(c),
                    Err(_) => return usage(),
                }
            };
            let stderr_tail = if args.len() == 8 {
                if args[6] != "--stderr-file" {
                    return usage();
                }
                match read_capped(std::path::Path::new(&args[7]), 64 * 1024) {
                    Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                    Ok(None) => {
                        eprintln!("learn: stderr file exceeds 64 KiB cap");
                        return ExitCode::FAILURE;
                    }
                    Err(e) => {
                        eprintln!("learn: cannot read stderr file: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                String::new()
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match store.record_failure(program, &args[4], exit_code, &stderr_tail, now) {
                Some(kind) => {
                    let code = save(&store);
                    if code == ExitCode::SUCCESS {
                        println!("recorded failure: {}", kind.label());
                    }
                    code
                }
                None => {
                    eprintln!(
                        "not recorded: consent is {} or the program is excluded; nothing written",
                        store.consent().label()
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "record-success" if args.len() == 5 => {
            let program = std::path::Path::new(&args[3]);
            if store.record_success(program, &args[4]) {
                let code = save(&store);
                if code == ExitCode::SUCCESS {
                    println!("recorded success");
                }
                code
            } else {
                eprintln!(
                    "not recorded: consent is {} or the program is excluded; nothing written",
                    store.consent().label()
                );
                ExitCode::FAILURE
            }
        }
        "recommend" if args.len() == 4 => {
            let program = std::path::Path::new(&args[3]);
            let installs = detect_runtimes(roots);
            let rec = store.recommend(program, &installs);
            match &rec.runtime_id {
                Some(id) => println!("recommended runtime: {id}"),
                None => println!("no runtime recommended"),
            }
            for reason in &rec.reasons {
                println!("  {reason}");
            }
            for suggestion in &rec.suggestions {
                println!(
                    "  suggestion{}: {}",
                    if suggestion.vm_fallback {
                        " (VM fallback)"
                    } else {
                        ""
                    },
                    suggestion.text
                );
            }
            ExitCode::SUCCESS
        }
        "forget" if args.len() == 4 => {
            let (failures, successes) = if args[3] == "--all" {
                store.forget_all()
            } else {
                store.forget_program(std::path::Path::new(&args[3]))
            };
            let code = save(&store);
            if code == ExitCode::SUCCESS {
                println!("forgot {failures} failure record(s), {successes} success entry(ies)");
            }
            code
        }
        "exclude" | "include" if args.len() == 4 => {
            let program = std::path::Path::new(&args[3]);
            let changed = if sub == "exclude" {
                store.exclude_program(program)
            } else {
                store.include_program(program)
            };
            if !changed {
                println!(
                    "no change (already {})",
                    if sub == "exclude" {
                        "excluded"
                    } else {
                        "included"
                    }
                );
                return ExitCode::SUCCESS;
            }
            save(&store)
        }
        "prune" if args.len() == 5 && args[3] == "--older-than-days" => {
            let Ok(days) = args[4].parse::<i64>() else {
                return usage();
            };
            if days < 0 {
                return usage();
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            // Saturating: a huge --older-than-days must not
            // overflow (panic in debug, wrap to a future
            // cutoff that prunes everything in release);
            // it means a cutoff in the distant past.
            let cutoff = now.saturating_sub(days.saturating_mul(86_400));
            let removed = store.prune_older_than(cutoff);
            let code = save(&store);
            if code == ExitCode::SUCCESS {
                println!("pruned {removed} failure record(s) older than {days} day(s)");
            }
            code
        }
        _ => usage(),
    }
}

/// One-line summary of the set fields in a settings block;
/// unset means inherit and is not printed.
fn describe_settings(s: &CompatSettings) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(r) = &s.runtime {
        parts.push(format!("runtime={r:?}"));
    }
    if let Some(id) = &s.prefix_id {
        parts.push(format!("prefix={id}"));
    }
    for (key, v) in [
        ("dxvk", s.dxvk),
        ("vkd3d", s.vkd3d),
        ("esync", s.esync),
        ("fsync", s.fsync),
    ] {
        if let Some(v) = v {
            parts.push(format!("{key}={}", if v { "on" } else { "off" }));
        }
    }
    if let Some(w) = s.windows_version {
        parts.push(format!("windows={}", w.as_str()));
    }
    if let Some((w, h)) = s.virtual_desktop {
        parts.push(format!("desktop={w}x{h}"));
    }
    if !s.dll_overrides.is_empty() {
        parts.push(format!("dll-overrides={}", s.dll_overrides.len()));
    }
    if !s.env.is_empty() {
        parts.push(format!("env={}", s.env.len()));
    }
    if !s.args.is_empty() {
        parts.push(format!("args={}", s.args.len()));
    }
    if parts.is_empty() {
        "(all inherit)".to_string()
    } else {
        parts.join(" ")
    }
}

/// `profile templates|list|show|resolve|add-template|remove|copy
/// ...`: per-app profile store (profile.rs). list/show/resolve
/// are read-only and never create the file; add-template copies
/// a built-in template into the store (templates are unverified
/// starting points, not per-title claims); remove edits the
/// store only; copy duplicates one profile into another store
/// (dry run unless `--execute`). Nothing here launches
/// anything.
fn profile_cli(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return usage();
    };
    if sub == "show" {
        return profile_show_cli(args, roots);
    }
    if sub == "copy" {
        return profile_copy_cli(args);
    }
    if sub == "templates" {
        if args.len() != 2 {
            return usage();
        }
        for t in profile_templates() {
            println!("{}  {}", t.id, t.name);
            println!("  {}", t.notes);
        }
        return ExitCode::SUCCESS;
    }
    // Validate subcommand + arity before touching the file, so
    // a malformed invocation never opens the store (Remy, #394).
    let arity_ok = match sub {
        "list" => args.len() == 3,
        "resolve" | "remove" => args.len() == 4,
        "add-template" => args.len() >= 4,
        _ => false,
    };
    if !arity_ok {
        return usage();
    }
    let Some(file) = args.get(2) else {
        return usage();
    };
    let file = PathBuf::from(file);
    let (mut store, skipped, existed) = match load_profile_store_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt profile line(s) skipped");
    }
    match sub {
        "list" => {
            if args.len() != 3 {
                return usage();
            }
            if !existed {
                println!("no profile store yet ({}); 0 profiles", file.display());
                return ExitCode::SUCCESS;
            }
            println!("global: {}", describe_settings(&store.global));
            for p in store.profiles() {
                let matcher = match &p.matcher {
                    ProfileMatch::ExactPath(path) => format!("exact path {path}"),
                    ProfileMatch::FileName(name) => format!("file name {name}"),
                    ProfileMatch::Extension(ext) => format!("extension .{ext}"),
                };
                println!(
                    "{}  {}  [{}]  {}",
                    p.id,
                    p.name,
                    matcher,
                    describe_settings(&p.settings)
                );
            }
            println!("{} profile(s)", store.profiles().len());
            ExitCode::SUCCESS
        }
        "resolve" => {
            let Some(program) = args.get(3).filter(|_| args.len() == 4) else {
                return usage();
            };
            let resolved = store.resolve(std::path::Path::new(program));
            for line in &resolved.provenance {
                println!("{line}");
            }
            println!("effective: {}", describe_settings(&resolved.settings));
            println!("(resolution only; nothing launched)");
            ExitCode::SUCCESS
        }
        "add-template" => {
            let Some(template_id) = args.get(3) else {
                return usage();
            };
            let mut id: Option<String> = None;
            let mut name: Option<String> = None;
            let mut i = 4;
            while i < args.len() {
                let slot = match args[i].as_str() {
                    "--id" => &mut id,
                    "--name" => &mut name,
                    _ => return usage(),
                };
                if slot.is_some() {
                    eprintln!("repeated flag {}", args[i]);
                    return usage();
                }
                let Some(value) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
                    eprintln!("{} needs a value", args[i]);
                    return usage();
                };
                *slot = Some(value.clone());
                i += 2;
            }
            let Some(mut profile) = profile_templates()
                .into_iter()
                .find(|t| t.id == *template_id)
            else {
                eprintln!("refused: no template {template_id:?} (see `profile templates`)");
                return ExitCode::from(1);
            };
            if let Some(id) = id {
                profile.id = id;
            }
            if let Some(name) = name {
                profile.name = name;
            }
            let added_id = profile.id.clone();
            if let Err(e) = store.add(profile) {
                eprintln!("refused: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = save_profile_store_file(&file, &store) {
                eprintln!("refused: {e}");
                return ExitCode::from(1);
            }
            println!(
                "added profile {added_id:?} from template {template_id:?} to {}",
                file.display()
            );
            ExitCode::SUCCESS
        }
        "remove" => {
            let Some(id) = args.get(3).filter(|_| args.len() == 4) else {
                return usage();
            };
            if store.remove(id).is_none() {
                eprintln!("refused: no profile {id:?} in the store");
                return ExitCode::from(1);
            }
            if let Err(e) = save_profile_store_file(&file, &store) {
                eprintln!("refused: {e}");
                return ExitCode::from(1);
            }
            println!("removed profile {id:?} from {}", file.display());
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

/// `vm registry list|add|remove|show <registry.txt> ...`:
/// saved VM specs (vmstore). list/show are read-only and never
/// create the file; add validates the spec structurally and
/// creates nothing on disk; remove unregisters only.
/// `vm control <registry.txt> <name> <action> [tag]
/// [--execute] [--timeout-secs N]` — managed lifecycle for a
/// registered VM: resolve the saved spec's QMP socket instead of
/// making the operator retype it for raw `qmp exec`. Dry run
/// unless `--execute`; a spec without `--qmp-socket` is refused
/// (nothing is spawned or signalled by name, ever).
fn vm_control_cli(args: &[String]) -> ExitCode {
    let mut positional: Vec<&str> = Vec::new();
    let mut execute = false;
    let mut timeout_secs: Option<u64> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--execute" => {
                if execute {
                    return usage();
                }
                execute = true;
            }
            "--timeout-secs" => {
                if timeout_secs.is_some() {
                    return usage();
                }
                let Some(n) = args.get(i + 1).and_then(|v| v.parse::<u64>().ok()) else {
                    return usage();
                };
                if !(1..=3600).contains(&n) {
                    eprintln!("--timeout-secs must be 1..=3600");
                    return usage();
                }
                timeout_secs = Some(n);
                i += 1;
            }
            flag if flag.starts_with("--") => {
                eprintln!("unknown flag {flag}");
                return usage();
            }
            other => positional.push(other),
        }
        i += 1;
    }
    let (Some(registry_file), Some(name), Some(action)) =
        (positional.first(), positional.get(1), positional.get(2))
    else {
        return usage();
    };
    let tag = positional.get(3).copied();
    if positional.len() > 4 {
        return usage();
    }
    let snapshot = matches!(
        *action,
        "snapshot-save" | "snapshot-load" | "snapshot-delete"
    );
    if snapshot != tag.is_some() {
        eprintln!("snapshot actions require a <tag>; other actions take none");
        return usage();
    }
    let command = match *action {
        "status" => QmpCommand::QueryStatus,
        "pause" => QmpCommand::Stop,
        "resume" => QmpCommand::Cont,
        "powerdown" => QmpCommand::SystemPowerdown,
        "quit" => QmpCommand::Quit,
        "snapshot-save" => QmpCommand::SnapshotSave {
            tag: tag.unwrap_or_default().to_string(),
            vmstate: "disk0".to_string(),
        },
        "snapshot-load" => QmpCommand::SnapshotLoad {
            tag: tag.unwrap_or_default().to_string(),
            vmstate: "disk0".to_string(),
        },
        "snapshot-delete" => QmpCommand::SnapshotDelete {
            tag: tag.unwrap_or_default().to_string(),
            vmstate: "disk0".to_string(),
        },
        _ => return usage(),
    };
    // Encode first: an invalid snapshot tag is refused before
    // the registry is even read.
    let encoded = match command.encode_redacted(2) {
        Ok(line) => line,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let Some(socket) = &spec.qmp_socket else {
        eprintln!(
            "refused: VM {name:?} was registered without --qmp-socket, so it has no \
             monitor to control; re-register it with --qmp-socket /abs/path.sock and \
             restart it with vm-run --registry"
        );
        return ExitCode::from(1);
    };
    if !execute {
        println!("would connect to QMP socket {}", socket.display());
        println!("would send {encoded}");
        for note in command.notes() {
            println!("note: {note}");
        }
        println!("dry run: no socket opened, nothing sent (pass --execute)");
        return ExitCode::SUCCESS;
    }
    match qmp_exec_unix(
        socket,
        &command,
        Duration::from_secs(timeout_secs.unwrap_or(10)),
    ) {
        Ok(outcome) => {
            println!("{name}: {}", outcome.describe());
            if *action == "status" {
                if let QmpMessage::Return { value, .. } = &outcome.response {
                    let state = match value.get("status") {
                        Some(Json::String(s)) => s.as_str(),
                        _ => "unknown",
                    };
                    let running = matches!(value.get("running"), Some(Json::Bool(true)));
                    println!("state: {state} (running: {running})");
                }
            }
            if matches!(outcome.response, QmpMessage::Error { .. }) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!(
                "refused: {e} (is {name:?} running via vm-run --registry? \
                 QEMU creates the socket at start and removes it at exit)"
            );
            ExitCode::from(1)
        }
    }
}

/// Verdict of the no-connect guest-agent socket probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuestSocketProbe {
    /// Nothing at the socket path.
    Absent,
    /// A real socket is at the path (bound serve or stale
    /// leftover; the probe does not connect, so it cannot
    /// tell which).
    Present,
    /// Something else is at the path, or it cannot be
    /// stat'ed; the refusal was already printed to stderr.
    Refused,
}

/// Probe `socket` without connecting (a connect would be
/// accepted as a guest session by a running serve), print
/// the verdict, and return it. `registry_file`/`name` are
/// only for the absent remedy line.
fn probe_guest_socket(
    socket: &std::path::Path,
    registry_file: &std::path::Path,
    name: &str,
) -> GuestSocketProbe {
    match std::fs::symlink_metadata(socket) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "absent: {} (no host serve bound; start `vm guest {} {} \
                 serve --execute` before or while the VM runs)",
                socket.display(),
                registry_file.display(),
                name
            );
            if let Some(parent) = socket.parent() {
                if !parent.as_os_str().is_empty() && !parent.is_dir() {
                    println!(
                        "note: parent directory {} does not exist; binding \
                         would fail until it is created",
                        parent.display()
                    );
                }
            }
            GuestSocketProbe::Absent
        }
        Err(e) => {
            eprintln!("refused: cannot stat {}: {e}", socket.display());
            GuestSocketProbe::Refused
        }
        Ok(md) if md.file_type().is_symlink() => {
            eprintln!(
                "refused: {} is a symlink; serve refuses symlinked socket \
                 paths, remove it or re-register with a real path",
                socket.display()
            );
            GuestSocketProbe::Refused
        }
        Ok(md) => {
            #[cfg(unix)]
            let is_socket = {
                use std::os::unix::fs::FileTypeExt;
                md.file_type().is_socket()
            };
            #[cfg(not(unix))]
            let is_socket = false;
            if is_socket {
                println!(
                    "present: {} is a socket (a host serve is bound, or a \
                     stale socket was left behind; status does not connect, \
                     so it cannot tell which)",
                    socket.display()
                );
                GuestSocketProbe::Present
            } else {
                eprintln!(
                    "refused: {} exists but is not a socket; serve would \
                     refuse to bind over it",
                    socket.display()
                );
                GuestSocketProbe::Refused
            }
        }
    }
}

/// `vm guest <registry.txt> <name> plan|status
/// [--status-file PATH [--require-stamp]
/// [--max-age-secs N]]|serve [--execute] [guest-agent
/// serve flags...]` — managed guest-agent channel for a
/// registered VM, the counterpart of `vm control` for the
/// QMP socket: resolve the saved spec's guest-agent socket
/// instead of making the operator retype it for raw
/// `guest-agent serve`, and derive the clipboard policy
/// from the spec (raw serve has no spec and always allows
/// shared clipboard; a spec registered with
/// `--no-clipboard` is honoured here). `plan` prints the
/// resolved channel and start-order notes, `status` probes
/// the socket path without connecting (connecting would
/// consume a guest session) and, with `--status-file PATH`,
/// also strictly reads that serve snapshot and prints its
/// last-reported counts/state and freshness verdict
/// alongside the socket verdict (exit 0 only when the
/// socket is present, the snapshot parses as
/// listening/serving, and its stamp is live, or legacy
/// without `--require-stamp`; a stale verdict —
/// writer-gone, socket-mismatch, clock-skew, or
/// stale-age past `--max-age-secs` — exits 1, as does an
/// unstamped snapshot under `--require-stamp`; the two
/// freshness flags are only valid after `--status-file`),
/// `serve`
/// is dry-run unless
/// `--execute`. A spec without `--guest-agent-socket` is
/// refused: the channel is opt-in surface and planning a
/// spec without it creates no virtio-serial port for QEMU
/// to dial.
fn vm_guest_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    let rest = &args[5..];
    // Validate the action and serve/status flags before
    // reading the registry, so a malformed invocation never
    // opens it (same rule as vm control).
    let (serve, status_file) = match action.as_str() {
        "plan" => {
            if !rest.is_empty() {
                return usage();
            }
            (None, None)
        }
        "status" => match rest {
            [] => (None, None),
            // --status-file first, then the freshness flags
            // in any order; --require-stamp/--max-age-secs
            // without --status-file (or before it) is usage.
            [flag, path, flags @ ..]
                if flag == "--status-file" && !path.is_empty() && !path.starts_with("--") =>
            {
                match parse_status_freshness_flags(flags) {
                    Some((require_stamp, max_age_secs)) => {
                        (None, Some((path.as_str(), require_stamp, max_age_secs)))
                    }
                    None => return usage(),
                }
            }
            _ => return usage(),
        },
        "serve" => match parse_guest_serve_flags(rest, true) {
            Some(parsed) => (Some(parsed), None),
            None => return usage(),
        },
        _ => return usage(),
    };
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let Some(socket) = &spec.guest_agent_socket else {
        eprintln!(
            "refused: VM {name:?} was registered without --guest-agent-socket, so its \
             plan has no guest-agent virtio-serial port; re-register it with \
             --guest-agent-socket /abs/path.sock and restart it with vm-run --registry"
        );
        return ExitCode::from(1);
    };
    let policy = ClipboardPolicy::from_spec(spec);
    let on_off = |b: bool| if b { "on" } else { "off" };
    match action.as_str() {
        "plan" => {
            println!("vm: {} ({})", spec.name, spec.guest.label());
            println!("guest-agent socket: {}", socket.display());
            println!(
                "seamless windows {}, shared clipboard {}, drag and drop {}",
                on_off(spec.seamless_windows),
                on_off(spec.shared_clipboard),
                on_off(spec.drag_and_drop)
            );
            println!(
                "clipboard policy: {}",
                if policy.enabled {
                    "enabled (both directions)"
                } else {
                    "disabled by spec (--no-clipboard)"
                }
            );
            if !spec.seamless_windows && !spec.shared_clipboard && !spec.drag_and_drop {
                println!(
                    "note: all seamless features are off; the channel still carries \
                     heartbeat, file transfer, and window control"
                );
            }
            println!(
                "equivalent raw command: crabby-compat guest-agent serve {}",
                socket.display()
            );
            println!(
                "managed status: crabby-compat vm guest {} {} status \
                 [--status-file PATH [--require-stamp] [--max-age-secs N]] \
                 (socket probe, plus last-reported serve counts/state and \
                 freshness verdict from the status file when given)",
                file.display(),
                name
            );
            println!(
                "note: QEMU dials this socket as client (chardev server=off), so the \
                 host serve must bind before or while the VM runs; the guest agent \
                 reconnects across reboots, so serve with --max-sessions N to \
                 survive them"
            );
            ExitCode::SUCCESS
        }
        "status" => {
            // Probe without connecting: a connect would be
            // accepted as a guest session by a running serve.
            let probe = probe_guest_socket(socket, &file, name);
            let Some((status_path, require_stamp, max_age_secs)) = status_file else {
                return if probe == GuestSocketProbe::Present {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            };
            // With a status file the socket verdict above is
            // not the whole answer: also strictly read the
            // last-reported serve snapshot, and only call the
            // channel up when both agree it is live.
            match read_serve_status(std::path::Path::new(status_path)) {
                Ok(status) => {
                    let freshness = print_serve_status(&status, Some(socket), max_age_secs);
                    let live = matches!(status.state, ServeState::Listening | ServeState::Serving);
                    let stale = freshness_is_stale(freshness);
                    if live && probe == GuestSocketProbe::Absent {
                        println!(
                            "note: inconsistent: status file reports {} but the \
                             guest-agent socket is absent; the serve may have died \
                             without publishing its end, or the snapshot is stale",
                            status.state.token()
                        );
                    } else if !live && probe == GuestSocketProbe::Present {
                        println!(
                            "note: status file reports {} but the guest-agent \
                             socket is present; the socket may be stale left \
                             behind by a finished serve",
                            status.state.token()
                        );
                    }
                    // Exit 0 only when socket present, state
                    // live, and freshness is Live, or Legacy
                    // without --require-stamp (legacy keeps
                    // the old behaviour, with the
                    // unknown-freshness caveat printed above).
                    // A live snapshot with a stale verdict
                    // (writer-gone, socket-mismatch,
                    // clock-skew, stale-age) exits 1 even
                    // when a socket file is present: two
                    // stale artefacts no longer agree into
                    // rc0. --require-stamp refuses an
                    // unstamped snapshot in any state.
                    if require_stamp && freshness == ServeFreshness::Legacy {
                        println!(
                            "note: --require-stamp refuses unstamped (legacy) \
                             snapshots; this snapshot carries no writer stamp"
                        );
                        ExitCode::from(1)
                    } else if live && stale {
                        println!(
                            "note: stale: status file reports {} but its \
                             freshness verdict ({}) proves it is no longer \
                             live as reported; the socket present at the \
                             path does not make this snapshot fresh",
                            status.state.token(),
                            freshness.token()
                        );
                        ExitCode::from(1)
                    } else if live && probe == GuestSocketProbe::Present {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "serve" => {
            let (options, execute) = serve.expect("serve flags parsed above");
            if !execute {
                println!("would bind guest-agent socket {}", socket.display());
                println!(
                    "would serve max {} session(s), {}s io timeout, {}s accept timeout",
                    options.max_sessions, options.timeout_secs, options.accept_timeout_secs
                );
                if let Some(inbox) = &options.file_options.inbox {
                    println!("file inbox: {}", inbox.display());
                }
                for send in &options.file_options.send_files {
                    println!("file to offer: {}", send.display());
                }
                if !options.window_control_options.requests.is_empty() {
                    let focus = options
                        .window_control_options
                        .requests
                        .iter()
                        .filter(|r| matches!(r, WindowControlRequest::Focus(_)))
                        .count();
                    let close = options.window_control_options.requests.len() - focus;
                    println!("window control queued: {focus} focus, {close} close request(s)");
                }
                if let Some(file) = &options.status_file {
                    println!("status file: {}", file.display());
                }
                println!(
                    "clipboard policy: {}",
                    if policy.enabled {
                        "enabled (both directions)"
                    } else {
                        "disabled by spec (--no-clipboard)"
                    }
                );
                println!("dry run: no socket bound, nothing served (pass --execute)");
                return ExitCode::SUCCESS;
            }
            run_guest_serve(socket, &options, &policy)
        }
        _ => usage(),
    }
}

fn vm_registry_cli(args: &[String]) -> ExitCode {
    let (Some(sub), Some(file)) = (args.get(2).map(String::as_str), args.get(3)) else {
        return usage();
    };
    let file = PathBuf::from(file);
    let (mut registry, skipped, existed) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    match sub {
        "list" => {
            if args.len() > 4 {
                return usage();
            }
            if !existed {
                println!("no registry file yet ({}); 0 VMs", file.display());
                return ExitCode::SUCCESS;
            }
            for vm in &registry.vms {
                println!(
                    "{}  {}  {} vCPU  {} MiB  {} GiB  {}",
                    vm.name,
                    vm.guest.label(),
                    vm.vcpus,
                    vm.ram_mib,
                    vm.disk_gib,
                    vm.disk_path.display()
                );
            }
            println!("{} VM(s)", registry.vms.len());
            ExitCode::SUCCESS
        }
        "show" => {
            let Some(name) = args.get(4).filter(|_| args.len() == 5) else {
                return usage();
            };
            let Some(vm) = registry.get(name) else {
                eprintln!("refused: no VM named {name:?} is registered");
                return ExitCode::from(1);
            };
            println!("name: {}", vm.name);
            println!("guest: {}", vm.guest.label());
            println!(
                "vcpus: {}  ram_mib: {}  disk_gib: {}",
                vm.vcpus, vm.ram_mib, vm.disk_gib
            );
            println!("disk: {}", vm.disk_path.display());
            println!(
                "network: {}  seamless: {}  clipboard: {}  drag-and-drop: {}  kvm: {}",
                match vm.network {
                    crabby_compat::vm::NetworkMode::Nat => "nat",
                    crabby_compat::vm::NetworkMode::HostOnly => "host-only",
                    crabby_compat::vm::NetworkMode::Off => "off",
                },
                vm.seamless_windows,
                vm.shared_clipboard,
                vm.drag_and_drop,
                vm.want_kvm
            );
            for addr in &vm.vfio_devices {
                println!(
                    "vfio-device: {addr}{}",
                    if vm.vfio_primary_gpu == Some(*addr) {
                        " (primary GPU, x-vga=on)"
                    } else {
                        ""
                    }
                );
            }
            if let Some(lg) = &vm.looking_glass {
                println!(
                    "looking-glass: {}x{} {}",
                    lg.width,
                    lg.height,
                    lg.shm_path.display()
                );
            }
            if let Some(socket) = &vm.spice_socket {
                println!("spice-socket: {}", socket.display());
            }
            if let Some(socket) = &vm.guest_agent_socket {
                println!("guest-agent socket: {}", socket.display());
            }
            if let Some(socket) = &vm.qmp_socket {
                println!("qmp socket: {}", socket.display());
            }
            if let Some(fw) = &vm.firmware {
                println!(
                    "firmware: code={} vars={} secure-boot={}",
                    fw.code_path.display(),
                    fw.vars_path.display(),
                    fw.secure_boot
                );
            }
            if let Some(socket) = &vm.tpm_socket {
                println!("tpm-socket: {}", socket.display());
            }
            for folder in &vm.shared_folders {
                println!(
                    "share: {} {} {} {}",
                    folder.tag,
                    folder.backend.label(),
                    if folder.read_only { "ro" } else { "rw" },
                    folder.host_path.display()
                );
            }
            println!("(stored spec only; disk/guest installation not verified)");
            ExitCode::SUCCESS
        }
        "remove" => {
            let Some(name) = args.get(4).filter(|_| args.len() == 5) else {
                return usage();
            };
            match registry.remove(name) {
                Ok(vm) => {
                    if let Err(e) = save_vm_registry_file(&file, &registry) {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                    println!(
                        "unregistered {} (disk {} untouched)",
                        vm.name,
                        vm.disk_path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "add" => {
            let Some(name) = args.get(4).filter(|n| !n.starts_with("--")) else {
                return usage();
            };
            let mut spec = SeamlessVmSpec::windows_default(name, PathBuf::new());
            let mut disk_seen = false;
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 5;
            while i < args.len() {
                let flag = args[i].as_str();
                let value = |i: usize| args.get(i + 1).filter(|v| !v.starts_with("--"));
                match flag {
                    "--disk"
                    | "--guest"
                    | "--vcpus"
                    | "--ram-mib"
                    | "--disk-gib"
                    | "--network"
                    | "--firmware-code"
                    | "--firmware-vars"
                    | "--tpm-socket"
                    | "--qmp-socket"
                    | "--guest-agent-socket"
                    | "--spice-socket"
                    | "--looking-glass" => {
                        if seen.contains(&flag) {
                            return usage();
                        }
                        seen.push(flag);
                        let Some(v) = value(i) else { return usage() };
                        match flag {
                            "--disk" => {
                                spec.disk_path = PathBuf::from(v);
                                disk_seen = true;
                            }
                            "--guest-agent-socket" => {
                                spec.guest_agent_socket = Some(PathBuf::from(v));
                            }
                            "--guest" => {
                                spec.guest = match v.as_str() {
                                    "windows" => GuestOs::Windows,
                                    "linux" => GuestOs::Linux,
                                    _ => return usage(),
                                }
                            }
                            "--qmp-socket" => {
                                spec.qmp_socket = Some(PathBuf::from(v));
                            }
                            "--network" => {
                                spec.network = match v.as_str() {
                                    "nat" => crabby_compat::vm::NetworkMode::Nat,
                                    "host-only" => crabby_compat::vm::NetworkMode::HostOnly,
                                    "off" => crabby_compat::vm::NetworkMode::Off,
                                    _ => return usage(),
                                }
                            }
                            "--spice-socket" => {
                                spec.spice_socket = Some(PathBuf::from(v));
                            }
                            "--tpm-socket" => spec.tpm_socket = Some(PathBuf::from(v)),
                            "--firmware-code" | "--firmware-vars" => {
                                let fw = spec.firmware.get_or_insert_with(|| FirmwareSpec {
                                    code_path: PathBuf::new(),
                                    vars_path: PathBuf::new(),
                                    secure_boot: false,
                                });
                                if flag == "--firmware-code" {
                                    fw.code_path = PathBuf::from(v);
                                } else {
                                    fw.vars_path = PathBuf::from(v);
                                }
                            }
                            "--vcpus" => match v.parse() {
                                Ok(n) => spec.vcpus = n,
                                Err(_) => return usage(),
                            },
                            "--ram-mib" => match v.parse() {
                                Ok(n) => spec.ram_mib = n,
                                Err(_) => return usage(),
                            },
                            "--looking-glass" => {
                                let Some((dims, path)) = v.split_once(':') else {
                                    return usage();
                                };
                                let Some((w, h)) = dims.split_once('x') else {
                                    return usage();
                                };
                                let (Ok(width), Ok(height)) = (w.parse(), h.parse()) else {
                                    return usage();
                                };
                                if path.is_empty() {
                                    return usage();
                                }
                                spec.looking_glass = Some(LookingGlassVm {
                                    shm_path: PathBuf::from(path),
                                    width,
                                    height,
                                });
                            }
                            _ => match v.parse() {
                                Ok(n) => spec.disk_gib = n,
                                Err(_) => return usage(),
                            },
                        }
                        i += 2;
                    }
                    "--share" | "--share-virtiofs" => {
                        let Some(v) = value(i) else { return usage() };
                        let Some((tag, path)) = v.split_once('=') else {
                            return usage();
                        };
                        let (path, read_only) = match path.strip_suffix(":ro") {
                            Some(p) => (p, true),
                            None => (path, false),
                        };
                        if tag.is_empty() || path.is_empty() {
                            return usage();
                        }
                        spec.shared_folders.push(SharedFolder {
                            host_path: PathBuf::from(path),
                            tag: tag.to_string(),
                            read_only,
                            backend: if flag == "--share-virtiofs" {
                                SharedFolderBackend::Virtiofs
                            } else {
                                SharedFolderBackend::NineP
                            },
                        });
                        i += 2;
                    }
                    "--vfio-device" | "--vfio-primary" => {
                        let Some(v) = value(i) else { return usage() };
                        let addr = match PciAddress::parse(v) {
                            Ok(a) => a,
                            Err(e) => {
                                eprintln!("{flag}: {e}");
                                return usage();
                            }
                        };
                        if flag == "--vfio-primary" {
                            if spec.vfio_primary_gpu.is_some() {
                                return usage();
                            }
                            spec.vfio_primary_gpu = Some(addr);
                        } else {
                            spec.vfio_devices.push(addr);
                        }
                        i += 2;
                    }
                    "--no-seamless" => {
                        spec.seamless_windows = false;
                        i += 1;
                    }
                    "--no-clipboard" => {
                        spec.shared_clipboard = false;
                        i += 1;
                    }
                    "--no-drag" => {
                        spec.drag_and_drop = false;
                        i += 1;
                    }
                    "--no-kvm" => {
                        spec.want_kvm = false;
                        i += 1;
                    }
                    "--secure-boot" => {
                        if seen.contains(&flag) {
                            return usage();
                        }
                        seen.push(flag);
                        spec.firmware
                            .get_or_insert_with(|| FirmwareSpec {
                                code_path: PathBuf::new(),
                                vars_path: PathBuf::new(),
                                secure_boot: false,
                            })
                            .secure_boot = true;
                        i += 1;
                    }
                    _ => return usage(),
                }
            }
            if !disk_seen {
                eprintln!("--disk FILE is required (the disk is registered, not created)");
                return usage();
            }
            match registry.add(spec) {
                Ok(()) => {
                    if let Err(e) = save_vm_registry_file(&file, &registry) {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                    println!("registered VM {name:?} (spec only; nothing created or spawned)");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

/// Strict `--max-age-secs N` value: canonical decimal
/// `u64` (digits only, no sign, no leading zero unless the
/// value is exactly `0`, which is allowed and means any
/// positive age is stale). Anything else is a usage error,
/// never clamped or reparsed leniently.
fn parse_max_age_secs(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

/// Shared strict parser for the status-reader freshness
/// flags, in any order, each at most once:
/// `[--require-stamp] [--max-age-secs N]`. An unknown flag,
/// a repeat, a missing value, or a non-canonical `N` is
/// `None` (the caller answers usage, exit 2). Returns
/// `(require_stamp, max_age_secs)`.
fn parse_status_freshness_flags(rest: &[String]) -> Option<(bool, Option<u64>)> {
    let mut require_stamp = false;
    let mut max_age_secs = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--require-stamp" if !require_stamp => {
                require_stamp = true;
                i += 1;
            }
            "--max-age-secs" if max_age_secs.is_none() => {
                max_age_secs = Some(parse_max_age_secs(rest.get(i + 1)?)?);
                i += 2;
            }
            _ => return None,
        }
    }
    Some((require_stamp, max_age_secs))
}

/// Whether a freshness verdict proves a snapshot claiming
/// a live state is not live as reported: the writer is
/// gone, the socket was replaced, the stamp is implausibly
/// in the future, or the snapshot is older than the
/// caller's `--max-age-secs`. `Live` and `Legacy` (unknown
/// freshness) are not stale verdicts.
fn freshness_is_stale(freshness: ServeFreshness) -> bool {
    matches!(
        freshness,
        ServeFreshness::WriterGone { .. }
            | ServeFreshness::SocketMismatch { .. }
            | ServeFreshness::ClockSkew { .. }
            | ServeFreshness::StaleAge { .. }
    )
}

/// Client selection shared by `spice client` and
/// `vm display ... client`: which SPICE client, an explicit
/// binary override, an optional spawn timeout, and whether
/// to actually spawn (dry run by default, like every other
/// guarded spawn in this CLI).
struct SpiceClientOptions {
    kind: Option<SpiceClientKind>,
    client_bin: Option<PathBuf>,
    timeout_secs: Option<u64>,
    execute: bool,
}

/// Strictly parse the SPICE-client flags (`--client`,
/// `--client-bin`, `--timeout-secs`, `--execute`, plus
/// `--socket` when `allow_socket`). `None` is a usage error
/// (rc2 at the caller): unknown or positional arguments,
/// repeated flags, missing or flag-swallowing values, a bad
/// `--client` value, and a non-canonical or out-of-range
/// `--timeout-secs` (canonical positive decimal, 1..=3600,
/// like `vm control`) all refuse. Callers validate before
/// reading any registry, so a malformed invocation never
/// opens it.
fn parse_spice_client_flags(
    args: &[String],
    allow_socket: bool,
) -> Option<(Option<PathBuf>, SpiceClientOptions)> {
    let mut socket: Option<PathBuf> = None;
    let mut options = SpiceClientOptions {
        kind: None,
        client_bin: None,
        timeout_secs: None,
        execute: false,
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if seen.contains(&flag) {
            eprintln!("{flag} given twice");
            return None;
        }
        seen.push(flag);
        if flag == "--execute" {
            options.execute = true;
            i += 1;
            continue;
        }
        let value = args
            .get(i + 1)
            .filter(|v| !v.is_empty() && !v.starts_with("--"))?;
        match flag {
            "--socket" if allow_socket => socket = Some(PathBuf::from(value)),
            "--client" => match SpiceClientKind::parse(value) {
                Some(kind) => options.kind = Some(kind),
                None => {
                    eprintln!("--client needs remote-viewer|spicy, got {value:?}");
                    return None;
                }
            },
            "--client-bin" => options.client_bin = Some(PathBuf::from(value)),
            "--timeout-secs" => match value.parse::<u64>() {
                Ok(n) if (1..=3600).contains(&n) && value == &n.to_string() => {
                    options.timeout_secs = Some(n)
                }
                _ => {
                    eprintln!("--timeout-secs must be a canonical positive number, 1..=3600");
                    return None;
                }
            },
            other => {
                eprintln!("unknown flag {other}");
                return None;
            }
        }
        i += 2;
    }
    Some((socket, options))
}

/// PATH directories for client-binary resolution, split from
/// the environment exactly as the shell would search them.
fn env_path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default()
}

fn print_spice_client_plan(plan: &SpiceClientPlan) {
    println!("spice client: {}", plan.kind.label());
    println!("socket: {}", plan.socket_path.display());
    println!("uri: {}", plan.uri);
    println!("argv: {}", plan.argv.join(" "));
    for warning in &plan.warnings {
        println!("  warning: {warning}");
    }
}

/// Plan (and, only on `--execute`, spawn) a SPICE client
/// against `socket`. Shared by raw `spice client` and the
/// `vm display` bridge so both enforce the same guarded
/// spawn: dry run by default, plan errors printed one per
/// line (rc1), and rc0 only when the client exits 0 without
/// timing out. No ticket ever rides in argv: the socket is
/// unix-only and filesystem permissions are the access
/// control.
fn run_spice_client(socket: &std::path::Path, options: SpiceClientOptions) -> ExitCode {
    let kind = options.kind.unwrap_or(SpiceClientKind::RemoteViewer);
    let plan = match plan_spice_client(
        socket,
        kind,
        options.client_bin.as_deref(),
        &env_path_dirs(),
    ) {
        Ok(plan) => plan,
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            return ExitCode::from(1);
        }
    };
    print_spice_client_plan(&plan);
    if !options.execute {
        println!("dry run; nothing spawned (pass --execute to start the client)");
        return ExitCode::SUCCESS;
    }
    // A GUI client normally runs until closed; no
    // --timeout-secs means wait for it (the looking-glass
    // client default).
    let timeout = match options.timeout_secs {
        Some(n) => Duration::from_secs(n),
        None => Duration::from_secs(365 * 24 * 3600),
    };
    match spawn_spice_client(&plan, timeout) {
        Ok(outcome) => {
            if !outcome.stdout.is_empty() {
                print!("{}", outcome.stdout);
            }
            if !outcome.stderr.is_empty() {
                eprint!("{}", outcome.stderr);
            }
            if outcome.truncated {
                eprintln!("(client output truncated at capture cap)");
            }
            if outcome.timed_out {
                eprintln!(
                    "client timed out after {}s and was killed",
                    options.timeout_secs.unwrap_or(0)
                );
                return ExitCode::from(1);
            }
            match outcome.exit_code {
                Some(0) => {
                    println!("client exited with code 0");
                    ExitCode::SUCCESS
                }
                Some(code) => {
                    eprintln!("client exited with code {code}");
                    ExitCode::from(1)
                }
                None => {
                    eprintln!("client ended by signal");
                    ExitCode::from(1)
                }
            }
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            ExitCode::from(1)
        }
    }
}

/// `spice client --socket PATH [--client remote-viewer|spicy]
/// [--client-bin PATH] [--timeout-secs N] [--execute]` —
/// guarded spawn of a SPICE client against an already-bound
/// unix socket (QEMU binds it at VM start). Dry run by
/// default; the raw counterpart of `vm display ... client`,
/// which resolves the socket from a registered spec instead.
fn spice_client_cli(args: &[String]) -> ExitCode {
    let Some((socket, options)) = parse_spice_client_flags(&args[2..], true) else {
        return usage();
    };
    let Some(socket) = socket else {
        eprintln!("spice client needs --socket PATH");
        return usage();
    };
    run_spice_client(&socket, options)
}

/// `vm display <registry.txt> <name> plan|status|client
/// [--client remote-viewer|spicy] [--client-bin PATH]
/// [--timeout-secs N] [--execute]` — managed SPICE display
/// for a registered VM, the counterpart of `vm control`
/// (QMP socket) and `vm guest` (guest-agent socket) for the
/// saved spec's SPICE socket. `plan` prints the resolved
/// display and the equivalent raw `spice client` command,
/// `status` probes the socket path without connecting
/// (presence is not proof a VM is running — a stale socket
/// looks the same), `client` is dry-run unless `--execute`.
/// `--client`/`--client-bin` are allowed on `plan` so the
/// equivalent command shows the chosen client;
/// `--execute`/`--timeout-secs` are client-only. A spec
/// without `--spice-socket` is refused: its plan has no
/// SPICE server surface for a client to attach to.
fn vm_display_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    if !matches!(action.as_str(), "plan" | "status" | "client") {
        return usage();
    }
    // Validate the flags before reading the registry, so a
    // malformed invocation never opens it (same rule as
    // vm control / vm guest).
    let Some((_, options)) = parse_spice_client_flags(&args[5..], false) else {
        return usage();
    };
    match action.as_str() {
        "plan" => {
            if options.execute || options.timeout_secs.is_some() {
                eprintln!("--execute/--timeout-secs are client-only");
                return usage();
            }
        }
        "status" => {
            if options.execute
                || options.timeout_secs.is_some()
                || options.kind.is_some()
                || options.client_bin.is_some()
            {
                eprintln!(
                    "status takes no client flags; --client/--client-bin belong to \
                     plan/client and --execute/--timeout-secs to client"
                );
                return usage();
            }
        }
        _ => {}
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let Some(socket) = &spec.spice_socket else {
        eprintln!(
            "refused: VM {name:?} was registered without --spice-socket, so its plan \
             has no SPICE server for a client to attach to; re-register it with \
             --spice-socket /abs/path.sock and restart it with vm-run --registry"
        );
        return ExitCode::from(1);
    };
    match action.as_str() {
        "plan" => {
            let policy = ClipboardPolicy::from_spec(spec);
            println!("vm: {} ({})", spec.name, spec.guest.label());
            println!("spice socket: {}", socket.display());
            println!(
                "clipboard policy: {}",
                if policy.enabled {
                    "enabled (both directions, via spice-vdagent in the guest)"
                } else {
                    "disabled by spec (--no-clipboard)"
                }
            );
            let kind_label = options
                .kind
                .as_ref()
                .map(|kind| kind.label())
                .unwrap_or("remote-viewer");
            let mut equivalent = format!(
                "crabby-compat spice client --socket {} --client {kind_label}",
                socket.display()
            );
            if let Some(bin) = &options.client_bin {
                equivalent.push_str(&format!(" --client-bin {}", bin.display()));
            }
            println!("equivalent raw command: {equivalent}");
            println!(
                "note: QEMU binds this socket at VM start (vm-run --registry {} {}), \
                 so start the VM first and attach the client after; the socket is \
                 unix-only and carries no ticket in argv",
                file.display(),
                name
            );
            println!("dry run; nothing spawned (plan only; use the client action to attach)");
            ExitCode::SUCCESS
        }
        "status" => match probe_spice_socket(socket) {
            SpiceSocketProbe::Absent => {
                println!(
                    "absent: {} (no SPICE server bound; start the VM with \
                     `vm-run --registry {} {}` — QEMU binds the socket at VM \
                     start — or check the registered --spice-socket path)",
                    socket.display(),
                    file.display(),
                    name
                );
                ExitCode::from(1)
            }
            SpiceSocketProbe::Present => {
                println!(
                    "present: {} is a socket (status does not connect, so this is \
                     not proof a VM is running; a stale socket left behind by a \
                     finished VM looks the same)",
                    socket.display()
                );
                ExitCode::SUCCESS
            }
            SpiceSocketProbe::Refused(reason) => {
                eprintln!("refused: {reason}");
                ExitCode::from(1)
            }
        },
        "client" => run_spice_client(socket, options),
        _ => usage(),
    }
}

/// Canonical decimal in `min..=max`: digits only, no sign,
/// no leading zeros (`007` refuses, like `+7`/`7.0`/` 7`).
/// `None` is a usage error (rc2 at the caller).
fn parse_canonical_u64(value: &str, min: u64, max: u64) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| (min..=max).contains(n))
}

/// `vm looking-glass <registry.txt> <name>
/// plan|status|client [client flags]` — managed Looking
/// Glass bridge for a registered VM, the counterpart of
/// `vm guest` for the IVSHMEM surface: width/height/shm
/// always come from the saved spec (`--looking-glass
/// WxH:/abs/shm-path` at registration), never from flags
/// here, so the client cannot drift from the device QEMU
/// was planned with. `plan` prints the resolved bridge and
/// the equivalent raw `looking-glass client` command,
/// `status` probes the shm path by metadata only (content
/// is never opened; a size match does not prove the VM or
/// the guest host service is running), and `client` is
/// dry-run unless `--execute`, spawning through the same
/// preflighted `plan_client_spawn`/`spawn_client` path as
/// the raw client. The raw client has no implicit
/// `--client-dir` default (never a guessed real home), so
/// neither does this bridge: `plan`/`status` need none,
/// `client` dry-run without one prints the unresolved
/// spawn plan, and `client --execute` requires it. SPICE
/// defaults to 127.0.0.1:5900, matching the raw client;
/// the spec stores no SPICE port. A spec without
/// `--looking-glass` is refused: planning it creates no
/// IVSHMEM device for a client to read.
fn vm_looking_glass_cli(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    let rest = &args[5..];
    // Validate the action and client flags before reading
    // the registry, so a malformed invocation never opens
    // it (same rule as vm guest / vm control).
    let mut client_dir: Option<PathBuf> = None;
    let mut client_binary: Option<String> = None;
    let mut spice_port: Option<u16> = Some(5900);
    let mut timeout_secs: Option<u64> = None;
    let mut execute = false;
    match action.as_str() {
        "plan" | "status" => {
            if !rest.is_empty() {
                eprintln!("vm looking-glass {action} takes no flags");
                return usage();
            }
        }
        "client" => {
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                if seen.contains(&flag) {
                    eprintln!("{flag} given twice");
                    return usage();
                }
                seen.push(flag);
                let value = rest
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"));
                match flag {
                    "--execute" => execute = true,
                    "--no-spice" => {
                        if seen.contains(&"--spice-port") {
                            eprintln!("--spice-port and --no-spice conflict");
                            return usage();
                        }
                        spice_port = None;
                    }
                    "--client-dir" | "--client" | "--spice-port" | "--timeout-secs" => {
                        let Some(value) = value else {
                            eprintln!("{flag} needs a value");
                            return usage();
                        };
                        match flag {
                            "--client-dir" => client_dir = Some(PathBuf::from(value)),
                            "--client" => client_binary = Some(value.clone()),
                            "--spice-port" => {
                                if seen.contains(&"--no-spice") {
                                    eprintln!("--spice-port and --no-spice conflict");
                                    return usage();
                                }
                                // Same bounds plan_looking_glass
                                // enforces, checked here so a bad
                                // port is rc2 before the registry.
                                let Some(port) = parse_canonical_u64(value, 1024, 65535) else {
                                    eprintln!(
                                        "--spice-port needs a canonical decimal port \
                                         1024..=65535, got {value:?}"
                                    );
                                    return usage();
                                };
                                spice_port = Some(port as u16);
                            }
                            _ => {
                                let Some(secs) = parse_canonical_u64(value, 1, 3600) else {
                                    eprintln!(
                                        "--timeout-secs needs a canonical decimal \
                                         1..=3600, got {value:?}"
                                    );
                                    return usage();
                                };
                                timeout_secs = Some(secs);
                            }
                        }
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            if execute && client_dir.is_none() {
                eprintln!(
                    "client --execute needs --client-dir DIR (the .../looking-glass \
                     config dir written by looking-glass write-config; there is no \
                     implicit home default)"
                );
                return usage();
            }
        }
        _ => return usage(),
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let Some(lg) = &spec.looking_glass else {
        eprintln!(
            "refused: VM {name:?} was registered without --looking-glass, so its \
             plan has no IVSHMEM shared-memory surface; re-register it (remove it \
             first) with --looking-glass WxH:/abs/shm-path and restart it with \
             vm-run --registry"
        );
        return ExitCode::from(1);
    };
    let req = LookingGlassRequest {
        width: lg.width,
        height: lg.height,
        guest: spec.guest,
        shm_path: lg.shm_path.clone(),
        spice_port,
        client_binary: client_binary
            .clone()
            .unwrap_or_else(|| LookingGlassRequest::default().client_binary),
        ..LookingGlassRequest::default()
    };
    let plan = match plan_looking_glass(&req) {
        Ok(plan) => plan,
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            return ExitCode::from(1);
        }
    };
    let size_mib = shm_size_mib(lg.width, lg.height);
    let expected_bytes = u64::from(size_mib) * 1024 * 1024;
    debug_assert_eq!(plan.shm_size_mib, size_mib);
    let spice_arg = match spice_port {
        Some(port) => format!(" --spice-port {port}"),
        None => " --no-spice".to_string(),
    };
    let client_arg = match &client_binary {
        Some(client) => format!(" --client {client}"),
        None => String::new(),
    };
    // `DIR` stays a placeholder until the operator names a
    // client dir; width/height/shm are the saved spec's.
    let raw_client_command = |dir: &str| {
        format!(
            "crabby-compat looking-glass client --client-dir {dir}{client_arg} \
             --width {} --height {} --shm {}{spice_arg}",
            lg.width,
            lg.height,
            lg.shm_path.display()
        )
    };
    match action.as_str() {
        "plan" => {
            println!("vm: {} ({})", spec.name, spec.guest.label());
            println!("shm path: {}", lg.shm_path.display());
            println!("resolution: {}x{}", lg.width, lg.height);
            println!("shm size: {size_mib} MiB ({expected_bytes} bytes)");
            println!(
                "spice: {}",
                match spice_port {
                    Some(port) => format!(
                        "127.0.0.1:{port} (raw client default; the spec stores no \
                         SPICE port, override on client with --spice-port/--no-spice)"
                    ),
                    None => "off".to_string(),
                }
            );
            println!("equivalent raw command: {}", raw_client_command("DIR"));
            println!(
                "managed client: crabby-compat vm looking-glass {} {} client \
                 --client-dir DIR [--execute]",
                file.display(),
                name
            );
            println!(
                "managed status: crabby-compat vm looking-glass {} {} status \
                 (shm metadata probe only)",
                file.display(),
                name
            );
            for warning in &plan.warnings {
                println!("  warning: {warning}");
            }
            println!(
                "note: frames only flow with a passed-through GPU in the VM, the \
                 Looking Glass host service/app running inside the {} guest at \
                 {}x{}, and the host client below; the IVSHMEM device alone \
                 displays nothing",
                spec.guest.label(),
                lg.width,
                lg.height
            );
            println!(
                "note: prepare and write-config are separate steps, not done here: \
                 `crabby-compat looking-glass prepare --width {} --height {} \
                 --shm {} --execute` creates the exact-size shm file, and \
                 `crabby-compat looking-glass write-config --client-dir DIR \
                 --tmpfiles-dir DIR --user NAME --shm {}{spice_arg} --execute` \
                 writes client.ini + tmpfiles conf",
                lg.width,
                lg.height,
                lg.shm_path.display(),
                lg.shm_path.display()
            );
            println!("read-only plan: nothing created, probed, or spawned");
            ExitCode::SUCCESS
        }
        "status" => {
            // Metadata only: the shm content is a live
            // framebuffer and is never opened here.
            match std::fs::symlink_metadata(&lg.shm_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!(
                        "absent: {} (no shm file; prepare it with `crabby-compat \
                         looking-glass prepare --width {} --height {} --shm {} \
                         --execute`, or let tmpfiles.d create it at boot, then \
                         start the VM)",
                        lg.shm_path.display(),
                        lg.width,
                        lg.height,
                        lg.shm_path.display()
                    );
                    if let Some(parent) = lg.shm_path.parent() {
                        if !parent.as_os_str().is_empty() && !parent.is_dir() {
                            println!(
                                "note: parent directory {} does not exist; \
                                 prepare would fail until it is created",
                                parent.display()
                            );
                        }
                    }
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("refused: cannot stat {}: {e}", lg.shm_path.display());
                    ExitCode::from(1)
                }
                Ok(md) if md.file_type().is_symlink() => {
                    eprintln!(
                        "refused: {} is a symlink; the client spawn refuses \
                         symlinked shm paths, remove it or re-register with a \
                         real path (target untouched)",
                        lg.shm_path.display()
                    );
                    ExitCode::from(1)
                }
                Ok(md) if !md.is_file() => {
                    eprintln!(
                        "refused: {} exists and is not a regular file; prepare \
                         and the client spawn would refuse it (left untouched)",
                        lg.shm_path.display()
                    );
                    ExitCode::from(1)
                }
                Ok(md) if md.len() != expected_bytes => {
                    eprintln!(
                        "refused: shm file {} is {} bytes, expected {expected_bytes} \
                         bytes ({size_mib} MiB for {}x{}): size mismatch, the VM \
                         side is not set up as registered (file left untouched; \
                         remove it yourself once no VM/client is using it, then \
                         prepare again)",
                        lg.shm_path.display(),
                        md.len(),
                        lg.width,
                        lg.height
                    );
                    ExitCode::from(1)
                }
                Ok(md) => {
                    println!(
                        "present: {} is a regular file, {} bytes (expected \
                         {expected_bytes} bytes, {size_mib} MiB for {}x{}); size \
                         matches",
                        lg.shm_path.display(),
                        md.len(),
                        lg.width,
                        lg.height
                    );
                    println!(
                        "note: metadata only, content not opened; a size match \
                         does not prove the VM or the guest host service is running"
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        "client" => {
            let timeout_note = match timeout_secs {
                Some(secs) => format!("{secs}s timeout"),
                None => "no timeout (waits for the client to close)".to_string(),
            };
            let Some(client_dir) = client_dir else {
                // Dry run only (--execute required the dir
                // above): print the unresolved spawn plan
                // without claiming any preflight.
                println!("vm: {} ({})", spec.name, spec.guest.label());
                println!(
                    "would spawn looking-glass client for {}x{}, shm {} \
                     ({size_mib} MiB, {expected_bytes} bytes), spice {}, \
                     {timeout_note}",
                    lg.width,
                    lg.height,
                    lg.shm_path.display(),
                    match spice_port {
                        Some(port) => format!("127.0.0.1:{port}"),
                        None => "off".to_string(),
                    }
                );
                if req.client_binary.contains('/') {
                    println!(
                        "client binary: {} (as given, not preflighted)",
                        req.client_binary
                    );
                } else {
                    match client_present_in(&req.client_binary, &roots.path_dirs) {
                        Some(p) => println!(
                            "client binary: {} (present on PATH, not spawned)",
                            p.display()
                        ),
                        None => println!(
                            "client binary: {} not found on PATH (honest: install \
                             it or pass --client PATH before use)",
                            req.client_binary
                        ),
                    }
                }
                println!("equivalent raw command: {}", raw_client_command("DIR"));
                for warning in &plan.warnings {
                    println!("  warning: {warning}");
                }
                println!(
                    "dry run: no --client-dir given, so shm/config/binary were \
                     not preflighted and nothing was spawned; pass --client-dir \
                     DIR (the .../looking-glass config dir from write-config; \
                     no implicit home default) to preflight, and --execute to \
                     start the client"
                );
                return ExitCode::SUCCESS;
            };
            let spawn_plan = match plan_client_spawn(&req, &client_dir, &roots.path_dirs) {
                Ok(spawn_plan) => spawn_plan,
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    return ExitCode::from(1);
                }
            };
            println!("vm: {} ({})", spec.name, spec.guest.label());
            println!(
                "looking-glass client: {} (config {}, shm {} {} bytes, {}x{}, \
                 spice {}, {timeout_note})",
                spawn_plan.argv.join(" "),
                spawn_plan.client_ini_path.display(),
                spawn_plan.shm_path.display(),
                spawn_plan.shm_size_bytes,
                lg.width,
                lg.height,
                match spice_port {
                    Some(port) => format!("127.0.0.1:{port}"),
                    None => "off".to_string(),
                }
            );
            for (key, value) in &spawn_plan.env {
                println!("  env {key}={value}");
            }
            for warning in &spawn_plan.warnings {
                println!("  warning: {warning}");
            }
            if !execute {
                println!(
                    "dry run: preflight passed, nothing was spawned (pass \
                     --execute to start the client)"
                );
                return ExitCode::SUCCESS;
            }
            // A GUI client normally runs until closed; no
            // --timeout-secs means wait for it, as the raw
            // client does.
            let timeout = match timeout_secs {
                None => Duration::from_secs(365 * 24 * 3600),
                Some(secs) => Duration::from_secs(secs),
            };
            match spawn_client(&spawn_plan, timeout) {
                Ok(outcome) => {
                    if !outcome.stdout.is_empty() {
                        print!("{}", outcome.stdout);
                    }
                    if !outcome.stderr.is_empty() {
                        eprint!("{}", outcome.stderr);
                    }
                    if outcome.truncated {
                        eprintln!("(client output truncated at capture cap)");
                    }
                    if outcome.timed_out {
                        eprintln!("client killed after {}s timeout", timeout_secs.unwrap_or(0));
                        return ExitCode::from(1);
                    }
                    match outcome.exit_code {
                        Some(0) => ExitCode::SUCCESS,
                        Some(code) => {
                            eprintln!("client exited with code {code}");
                            ExitCode::from(1)
                        }
                        None => {
                            eprintln!("client ended by signal");
                            ExitCode::from(1)
                        }
                    }
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

/// `vm status <registry.txt> <name>` — read-only aggregate
/// over every seam the saved spec configures (disk,
/// firmware code/vars, QMP/guest-agent/SPICE/TPM sockets,
/// looking-glass shm), the one-glance counterpart of the
/// per-channel `vm control`/`vm guest` probes. The probe is
/// metadata-only: nothing is connected to (a connect to the
/// guest-agent socket would consume a guest session), so a
/// present socket may be stale and presence is not proof
/// the VM is running. Exit 0 only when every configured
/// seam is present; an absent or refused seam exits 1.
fn vm_status_cli(args: &[String]) -> ExitCode {
    // Validate strictly before reading the registry, so a
    // malformed invocation never opens it (same rule as
    // vm control/vm guest).
    let (Some(registry_file), Some(name)) = (args.get(2), args.get(3)) else {
        return usage();
    };
    if args.len() > 4 || registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let report = probe_vm_status(spec);
    println!("vm: {}", esc_display(&report.name));
    for seam in &report.seams {
        let state = match seam.state {
            SeamState::NotConfigured => "not-configured",
            SeamState::Absent => "absent",
            SeamState::Present => "present",
            SeamState::Refused => "refused",
        };
        println!("{}: {state} — {}", seam.seam, esc_display(&seam.detail));
    }
    println!(
        "summary: {} configured, {} present, {} absent, {} refused",
        report.configured(),
        report.present(),
        report.absent(),
        report.refused()
    );
    println!(
        "note: metadata-only probe; nothing was connected to, and a present \
         socket may be stale (left behind by a finished process), so presence \
         is not proof the VM is running"
    );
    if report.all_present() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Print the swtpm argv, QEMU fragment, and binary verdict
/// shared by raw `tpm plan|serve` and `vm tpm plan|serve`.
fn print_swtpm_plan(spec: &SwtpmSpec, binary: Option<&std::path::Path>) {
    println!("tpm plan: {}", spec.argv().join(" "));
    println!(
        "  QEMU: -chardev socket,id=chrtpm,path={} \
         -tpmdev emulator,id=tpm0,chardev=chrtpm \
         -device tpm-tis,tpmdev=tpm0",
        spec.socket_path.display()
    );
    match binary {
        Some(path) => println!("  swtpm binary: {}", path.display()),
        None => println!("  swtpm binary: not found on PATH (unavailable)"),
    }
}

/// Spawn the guarded swtpm supervisor, hold it for `hold`,
/// then stop it (socket removed, state dir kept), shared by
/// raw `tpm serve --execute` and `vm tpm serve --execute`.
/// `SwtpmSupervisor::spawn` already refuses an existing
/// socket path instead of replacing it, so callers must not
/// pre-probe the socket (that would be a racy double check).
fn execute_swtpm_serve(spec: &SwtpmSpec, binary: &std::path::Path, hold: Duration) -> ExitCode {
    let mut supervisor = match SwtpmSupervisor::spawn(spec, binary, Duration::from_secs(10)) {
        Ok(supervisor) => supervisor,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    println!(
        "swtpm serving {} (state {}); holding for {:?}",
        spec.socket_path.display(),
        spec.state_dir.display(),
        hold
    );
    std::thread::sleep(hold);
    supervisor.stop();
    println!("swtpm stopped; socket removed, state dir kept");
    ExitCode::SUCCESS
}

/// `vm tpm <registry.txt> <name> plan|status|serve
/// --state-dir DIR [--swtpm PATH] [--timeout-secs N]
/// [--execute]` — managed swtpm for a registered VM, the
/// counterpart of `vm control`/`vm guest` for the TPM
/// socket: resolve the saved spec's `tpm_socket` instead of
/// making the operator retype it for raw `tpm serve`. The
/// spec does not store a state dir, so `plan`/`serve`
/// require `--state-dir DIR` explicitly; `status` takes no
/// flags and probes the socket path metadata only, never
/// connecting (connecting would consume the TPM channel).
/// `plan`/`status` are read-only; `serve` is dry-run unless
/// `--execute`. A spec without `--tpm-socket` is refused.
fn vm_tpm_cli(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    if !matches!(action.as_str(), "plan" | "status" | "serve") {
        return usage();
    }
    // Validate the action and flags before reading the
    // registry, so a malformed invocation never opens it
    // (same rule as vm guest/vm control). Repeats, unknown
    // flags, positionals, missing values, and values
    // starting with `--` are all usage errors.
    let mut state_dir: Option<PathBuf> = None;
    let mut swtpm: Option<PathBuf> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut execute = false;
    let rest = &args[5..];
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--execute" => {
                if execute {
                    return usage();
                }
                execute = true;
                i += 1;
            }
            "--state-dir" | "--swtpm" => {
                let slot = if rest[i] == "--state-dir" {
                    &mut state_dir
                } else {
                    &mut swtpm
                };
                match rest.get(i + 1) {
                    Some(v) if !v.starts_with("--") && slot.is_none() => {
                        *slot = Some(PathBuf::from(v));
                        i += 2;
                    }
                    _ => return usage(),
                }
            }
            "--timeout-secs" => match rest.get(i + 1) {
                Some(v) if timeout_secs.is_none() && !v.starts_with("--") => {
                    match v.parse::<u64>() {
                        // Mirror raw `tpm`: 0..=3600.
                        Ok(n) if n <= 3600 => timeout_secs = Some(n),
                        _ => return usage(),
                    }
                    i += 2;
                }
                _ => return usage(),
            },
            _ => return usage(),
        }
    }
    // Per-action flag rules: status takes no flags at all;
    // plan/serve require --state-dir (the spec does not
    // store it); --swtpm/--timeout-secs/--execute are
    // serve-only.
    let flags_ok = match action.as_str() {
        "status" => state_dir.is_none() && swtpm.is_none() && timeout_secs.is_none() && !execute,
        "plan" => state_dir.is_some() && swtpm.is_none() && timeout_secs.is_none() && !execute,
        "serve" => state_dir.is_some(),
        _ => false,
    };
    if !flags_ok {
        return usage();
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let Some(socket) = &spec.tpm_socket else {
        eprintln!(
            "refused: VM {name:?} was registered without --tpm-socket, so it has no \
             TPM socket to plan or serve; re-register it with --tpm-socket \
             /abs/path.sock and restart it with vm-run --registry"
        );
        return ExitCode::from(1);
    };
    if action == "status" {
        // Probe metadata only, never connect: connecting
        // would consume the TPM channel QEMU dials.
        // symlink_metadata so a symlink is reported as one
        // (and left untouched), not followed to its target.
        return match std::fs::symlink_metadata(socket) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!(
                    "absent: {} (no swtpm serving; start `crabby-compat vm tpm {} {} \
                     serve --state-dir DIR --execute`, or run the VM with \
                     vm-run --registry --tpm-state-dir DIR, which spawns swtpm \
                     automatically)",
                    socket.display(),
                    file.display(),
                    name
                );
                if let Some(parent) = socket.parent() {
                    if !parent.as_os_str().is_empty() && !parent.is_dir() {
                        println!(
                            "note: parent directory {} does not exist; binding \
                             would fail until it is created",
                            parent.display()
                        );
                    }
                }
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("refused: cannot stat {}: {e}", socket.display());
                ExitCode::from(1)
            }
            Ok(md) if md.file_type().is_symlink() => {
                eprintln!(
                    "refused: {} is a symlink; swtpm refuses symlinked socket \
                     paths, remove it or re-register with a real path \
                     (left untouched)",
                    socket.display()
                );
                ExitCode::from(1)
            }
            Ok(md) => {
                #[cfg(unix)]
                let is_socket = {
                    use std::os::unix::fs::FileTypeExt;
                    md.file_type().is_socket()
                };
                #[cfg(not(unix))]
                let is_socket = false;
                if is_socket {
                    println!(
                        "present: {} is a socket (presence is not proof swtpm is \
                         alive: a stale socket may have been left behind, and \
                         status does not connect, so it cannot tell which)",
                        socket.display()
                    );
                    ExitCode::SUCCESS
                } else {
                    eprintln!(
                        "refused: {} exists but is not a socket; swtpm would \
                         refuse to bind over it (left untouched)",
                        socket.display()
                    );
                    ExitCode::from(1)
                }
            }
        };
    }
    let state_dir = state_dir.expect("plan/serve require --state-dir, validated above");
    let tpm_spec = match plan_swtpm(socket, &state_dir) {
        Ok(spec) => spec,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    // plan takes no --swtpm, so this is detection there;
    // serve honours an explicit --swtpm over detection.
    let binary = match &swtpm {
        Some(path) => Some(path.clone()),
        None => detect_swtpm(&roots.path_dirs),
    };
    println!("vm: {} ({})", spec.name, spec.guest.label());
    println!("tpm socket: {}", socket.display());
    println!("tpm state dir: {}", state_dir.display());
    print_swtpm_plan(&tpm_spec, binary.as_deref());
    println!(
        "equivalent raw command: crabby-compat tpm serve --socket {} --state-dir {}",
        socket.display(),
        state_dir.display()
    );
    println!(
        "note: state dir is the TPM identity and is kept; swtpm must serve before \
         QEMU starts (vm-run --registry --tpm-state-dir spawns it automatically)"
    );
    if action == "plan" {
        println!("dry run: nothing spawned");
        return ExitCode::SUCCESS;
    }
    if !execute {
        println!("dry run: nothing spawned (pass --execute to serve)");
        return ExitCode::SUCCESS;
    }
    let Some(binary) = binary else {
        eprintln!("unavailable: swtpm not found on PATH; nothing spawned");
        return ExitCode::from(1);
    };
    if swtpm.is_some() && std::fs::symlink_metadata(&binary).is_err() {
        eprintln!(
            "unavailable: swtpm binary {} not found; nothing spawned",
            binary.display()
        );
        return ExitCode::from(1);
    }
    // No socket pre-probe here: SwtpmSupervisor::spawn
    // already refuses an existing socket path (see
    // execute_swtpm_serve), and probing first would race it.
    execute_swtpm_serve(
        &tpm_spec,
        &binary,
        Duration::from_secs(timeout_secs.unwrap_or(30)),
    )
}

/// `vm vfio <registry.txt> <name> plan|status|prepare|restore
/// [flags]` — managed VFIO passthrough for a registered VM,
/// the counterpart of `vm control`/`vm guest` for the saved
/// spec's `vfio-device`/`vfio-primary` lines: resolve the
/// recorded devices instead of making the operator retype
/// them for raw `vfio plan|prepare|restore`. `plan` is the
/// raw dry-run plan plus the equivalent raw command line,
/// `status` reports per-device readiness from a sysfs
/// snapshot (exit 0 only when every device is bound to
/// `vfio-pci`), and `prepare`/`restore` mirror the raw
/// execution and `--state` handling exactly (original drivers
/// recorded before prepare touches sysfs, rollback attempted
/// on prepare failure, state removed after a clean restore),
/// dry-run unless `--execute`. A spec with no VFIO devices is
/// refused with the re-register remedy for every action, and
/// a managed restore refuses a state record naming devices
/// outside the spec, so it can never rebind a foreign device.
/// All argument validation happens before the registry is
/// read, so a malformed invocation never opens it.
fn vm_vfio_cli(args: &[String], path_dirs: &[PathBuf]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    if !matches!(action.as_str(), "plan" | "status" | "prepare" | "restore") {
        return usage();
    }
    let mut sysfs_root = PathBuf::from("/sys");
    let mut sysfs_root_seen = false;
    let mut state_file: Option<PathBuf> = None;
    let mut execute = false;
    let mut romfiles: Vec<(PciAddress, PathBuf)> = Vec::new();
    let rest = &args[5..];
    let mut i = 0;
    while i < rest.len() {
        // A flag value may not be empty or swallow the next
        // flag, matching the other subcommands.
        let value = rest
            .get(i + 1)
            .filter(|v| !v.is_empty() && !v.starts_with("--"));
        match rest[i].as_str() {
            "--sysfs-root" => {
                let Some(v) = value.filter(|_| !sysfs_root_seen) else {
                    return usage();
                };
                sysfs_root_seen = true;
                sysfs_root = PathBuf::from(v);
                i += 2;
            }
            "--state" => {
                let Some(v) = value.filter(|_| state_file.is_none()) else {
                    return usage();
                };
                state_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--romfile" => {
                let Some((addr, file)) = value.and_then(|v| v.split_once('=')) else {
                    return usage();
                };
                let Ok(addr) = PciAddress::parse(addr) else {
                    return usage();
                };
                if file.is_empty() || romfiles.iter().any(|(a, _)| *a == addr) {
                    return usage();
                }
                romfiles.push((addr, PathBuf::from(file)));
                i += 2;
            }
            "--execute" => {
                if execute {
                    return usage();
                }
                execute = true;
                i += 1;
            }
            flag if flag.starts_with("--") => {
                eprintln!("unknown flag {flag}");
                return usage();
            }
            _ => return usage(),
        }
    }
    // Flag/action compatibility, still before the registry:
    // plan/status are read-only, prepare/restore need the
    // original-driver record, and romfiles only shape a plan.
    match action.as_str() {
        "plan" if execute || state_file.is_some() => return usage(),
        "status" if execute || state_file.is_some() || !romfiles.is_empty() => return usage(),
        "prepare" | "restore" if state_file.is_none() => {
            eprintln!("vm vfio {action} requires --state FILE (original-driver record)");
            return usage();
        }
        "restore" if !romfiles.is_empty() => return usage(),
        _ => {}
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let mut request = match request_from_spec(spec) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    for (addr, rom) in romfiles {
        if !request.devices.contains(&addr) {
            eprintln!(
                "refused: romfile given for {addr}, which is not a VFIO device of VM {name:?}"
            );
            return ExitCode::from(1);
        }
        request.romfiles.insert(addr, rom);
    }
    // The sysfs root spelled back into equivalent/hint
    // command lines only when the operator overrode it.
    let sysfs_flag = if sysfs_root_seen {
        format!(" --sysfs-root {}", sysfs_root.display())
    } else {
        String::new()
    };
    match action.as_str() {
        "plan" => {
            println!("vm: {} ({})", spec.name, spec.guest.label());
            for addr in &request.devices {
                println!(
                    "vfio-device: {addr}{}",
                    if request.primary_gpu == Some(*addr) {
                        " (primary GPU, x-vga=on)"
                    } else {
                        ""
                    }
                );
            }
            let mut raw = String::from("crabby-compat vfio plan");
            for addr in &request.devices {
                raw.push_str(&format!(" {addr}"));
            }
            if let Some(primary) = request.primary_gpu {
                raw.push_str(&format!(" --primary {primary}"));
            }
            for (addr, rom) in &request.romfiles {
                raw.push_str(&format!(" --romfile {addr}={}", rom.display()));
            }
            raw.push_str(&sysfs_flag);
            println!("equivalent raw command: {raw}");
            let groups = match probe_iommu_groups_checked(&sysfs_root) {
                Ok(groups) => groups,
                Err(e) => {
                    eprintln!("refused: IOMMU probe incomplete: {e}");
                    return ExitCode::from(1);
                }
            };
            match plan_passthrough(&request, &groups) {
                Ok(plan) => {
                    for device in &plan.devices {
                        println!("device: {}", device.describe());
                    }
                    println!("qemu args: {}", plan.qemu_args.join(" "));
                    for step in &plan.prepare_steps {
                        println!("prepare: {}", step.describe());
                    }
                    for step in &plan.restore_steps {
                        println!("restore: {}", step.describe());
                    }
                    for w in &plan.warnings {
                        println!("warning: {w}");
                    }
                    println!(
                        "note: prepare must run before vm-run --registry (vm vfio {} {} prepare --state FILE --execute{sysfs_flag}); QEMU cannot claim a device still bound to its host driver",
                        file.display(),
                        name
                    );
                    println!("dry run: nothing was unbound, written, or executed");
                    ExitCode::SUCCESS
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        "status" => match status_for_spec(spec, &sysfs_root) {
            Ok(statuses) => {
                print!("{}", render_status(name, &statuses));
                if all_ready(&statuses) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                eprintln!("refused: {e}");
                ExitCode::from(1)
            }
        },
        "prepare" => {
            let state = state_file.expect("prepare --state validated above");
            println!("vm: {} ({})", spec.name, spec.guest.label());
            let groups = match probe_iommu_groups_checked(&sysfs_root) {
                Ok(groups) => groups,
                Err(e) => {
                    eprintln!("refused: IOMMU probe incomplete: {e}");
                    return ExitCode::from(1);
                }
            };
            match plan_passthrough(&request, &groups) {
                Ok(plan) => {
                    for step in &plan.prepare_steps {
                        println!("prepare: {}", step.describe());
                    }
                    for w in &plan.warnings {
                        println!("warning: {w}");
                    }
                    if !execute {
                        println!(
                            "dry run: would record {} device(s) in {} and execute the steps above; nothing was unbound, written, or executed",
                            plan.recorded_drivers.len(),
                            state.display()
                        );
                        return ExitCode::SUCCESS;
                    }
                    if plan.recorded_drivers.is_empty() {
                        println!("nothing to prepare: every device is already on vfio-pci");
                        return ExitCode::SUCCESS;
                    }
                    // Record originals before touching sysfs;
                    // an existing record is never clobbered.
                    if let Err(e) = save_prepared_state(&state, &plan.recorded_drivers) {
                        eprintln!("refused: cannot write state {}: {e}", state.display());
                        return ExitCode::from(1);
                    }
                    match execute_vfio_steps(&plan.prepare_steps, &sysfs_root, path_dirs) {
                        Ok(report) => {
                            for done in &report.completed {
                                println!("done: {done}");
                            }
                            println!(
                                "prepared; restore with: crabby-compat vm vfio {} {} restore --state {} --execute{sysfs_flag}",
                                file.display(),
                                name,
                                state.display()
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!(
                                "prepare failed after {} completed step(s): {}",
                                err.completed.len(),
                                err.message
                            );
                            for done in &err.completed {
                                eprintln!("completed before failure: {done}");
                            }
                            // Best-effort rollback to the
                            // recorded original drivers; the
                            // state file stays either way so
                            // restore can be retried.
                            match execute_vfio_steps(&plan.restore_steps, &sysfs_root, path_dirs) {
                                Ok(_) => eprintln!(
                                    "rollback to original drivers completed; state kept at {}",
                                    state.display()
                                ),
                                Err(rb) => eprintln!(
                                    "rollback also failed: {}; state kept at {} for manual restore",
                                    rb.message,
                                    state.display()
                                ),
                            }
                            ExitCode::from(1)
                        }
                    }
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        "restore" => {
            let state = state_file.expect("restore --state validated above");
            println!("vm: {} ({})", spec.name, spec.guest.label());
            match load_prepared_state_with_identity(&state) {
                Ok((recorded, state_identity)) => {
                    // Managed restore only ever rebinds this
                    // VM's recorded devices; a state record
                    // naming anything else is foreign and
                    // refused whole, before any step runs.
                    let foreign: Vec<String> = recorded
                        .iter()
                        .map(|(addr, _)| addr)
                        .filter(|addr| !request.devices.contains(addr))
                        .map(|addr| addr.to_string())
                        .collect();
                    if !foreign.is_empty() {
                        eprintln!(
                            "refused: state {} records device(s) {} that are not VFIO devices of VM {name:?}; managed restore will not rebind foreign devices (use raw vfio restore --state {} if that record is really yours)",
                            state.display(),
                            foreign.join(", "),
                            state.display()
                        );
                        return ExitCode::from(1);
                    }
                    let steps = match restore_steps_for_checked(&recorded) {
                        Ok(steps) => steps,
                        Err(e) => {
                            eprintln!("refused: recorded VFIO state invalid: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    for step in &steps {
                        println!("restore: {}", step.describe());
                    }
                    if !execute {
                        println!("dry run: nothing was unbound, written, or executed");
                        return ExitCode::SUCCESS;
                    }
                    match execute_vfio_steps(&steps, &sysfs_root, path_dirs) {
                        Ok(report) => {
                            for done in &report.completed {
                                println!("done: {done}");
                            }
                            // Only the inode read at load: a foreign file
                            // swapped onto the state path during the
                            // restore is left exactly as found.
                            match remove_prepared_state_if_unchanged(&state, state_identity) {
                                Ok(true) => {
                                    println!("restored; state {} removed", state.display())
                                }
                                Ok(false) => println!(
                                    "restored; state {} changed during restore and was left in place",
                                    state.display()
                                ),
                                Err(e) => println!(
                                    "restored; could not remove state {}: {e}",
                                    state.display()
                                ),
                            }
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!(
                                "restore failed after {} completed step(s): {}",
                                err.completed.len(),
                                err.message
                            );
                            for done in &err.completed {
                                eprintln!("completed before failure: {done}");
                            }
                            eprintln!("state kept at {} for retry", state.display());
                            ExitCode::from(1)
                        }
                    }
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

/// Print a core-rendered block, guaranteeing exactly the
/// trailing newline the following `println!` notes need.
fn print_block(block: &str) {
    print!("{block}");
    if !block.ends_with('\n') {
        println!();
    }
}

/// `vm shared <registry.txt> <name> plan|status|serve
/// [--virtiofsd PATH] [--timeout-secs N] [--execute]` —
/// managed shared folders for a registered VM, the
/// counterpart of `vm control` / `vm guest` for the saved
/// spec's `--share` / `--share-virtiofs` folders: resolve
/// them from the registry instead of making the operator
/// retype tags and host paths. `plan` prints the resolved
/// folders and daemon argvs, `status` probes host paths
/// and virtiofs sockets by metadata only (never connects;
/// exit 0 only when every folder is ready), `serve`
/// supervises the virtiofsd daemons through the guarded
/// [`DaemonSupervisor`] and holds them for `--timeout-secs`
/// (default 30, as `tpm serve`), dry-run unless
/// `--execute`. 9p folders need no daemon — QEMU serves
/// them built-in — so a 9p-only spec's serve dry-run just
/// prints the plan and that note, while `--execute`
/// refuses honestly rather than hold nothing. A spec
/// without shared folders is refused with the re-register
/// remedy. Arguments are validated strictly (exit 2)
/// before the registry is read, as in `vm guest`.
fn vm_shared_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    let rest = &args[5..];
    // Validate the action and serve flags before reading
    // the registry, so a malformed invocation never opens
    // it (same rule as vm guest / vm control). The serve
    // flags are serve-only: plan/status take no rest args.
    let mut execute = false;
    let mut virtiofsd: Option<PathBuf> = None;
    let mut timeout_secs: Option<u64> = None;
    match action.as_str() {
        "plan" | "status" => {
            if !rest.is_empty() {
                return usage();
            }
        }
        "serve" => {
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--execute" => {
                        if execute {
                            eprintln!("repeated --execute");
                            return usage();
                        }
                        execute = true;
                    }
                    "--virtiofsd" => {
                        if virtiofsd.is_some() {
                            return usage();
                        }
                        match rest.get(i + 1) {
                            Some(v) if !v.is_empty() && !v.starts_with("--") => {
                                virtiofsd = Some(PathBuf::from(v));
                                i += 1;
                            }
                            _ => return usage(),
                        }
                    }
                    "--timeout-secs" => {
                        if timeout_secs.is_some() {
                            return usage();
                        }
                        // Canonical decimal only (`+5`, `05`,
                        // `0x10` refuse), 1..=3600 as in
                        // vm control / tpm serve.
                        let parsed = rest.get(i + 1).and_then(|v| {
                            let canonical = !v.is_empty()
                                && v.bytes().all(|b| b.is_ascii_digit())
                                && !(v.len() > 1 && v.starts_with('0'));
                            canonical.then(|| v.parse::<u64>().ok()).flatten()
                        });
                        match parsed {
                            Some(n) if (1..=3600).contains(&n) => {
                                timeout_secs = Some(n);
                                i += 1;
                            }
                            _ => {
                                eprintln!("--timeout-secs must be 1..=3600");
                                return usage();
                            }
                        }
                    }
                    flag if flag.starts_with("--") => {
                        eprintln!("unknown flag {flag}");
                        return usage();
                    }
                    _ => return usage(),
                }
                i += 1;
            }
        }
        _ => return usage(),
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    if spec.shared_folders.is_empty() {
        eprintln!(
            "refused: VM {name:?} was registered without --share/--share-virtiofs, so it \
             has no shared folders to plan, probe, or serve; re-register it with \
             --share tag=/abs/path[:ro] and/or --share-virtiofs tag=/abs/path[:ro] and \
             restart it with vm-run --registry"
        );
        return ExitCode::from(1);
    }
    match action.as_str() {
        "plan" => {
            print_block(&render_plan(spec));
            println!(
                "managed serve: crabby-compat vm shared {} {} serve [--execute] \
                 (supervises the virtiofsd daemons only; 9p shares are served by \
                 QEMU itself, and virtiofsd must be listening before QEMU starts)",
                file.display(),
                name
            );
            ExitCode::SUCCESS
        }
        "status" => {
            // Metadata only: core never connects to a
            // virtiofs socket, so a running daemon is not
            // disturbed and a stale socket cannot pass as
            // live beyond what its state label claims.
            let statuses = folder_statuses(spec);
            print_block(&shared_render_status(&statuses));
            if shared_all_ready(&statuses) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "serve" => {
            let argvs = daemon_argvs(spec);
            if argvs.is_empty() {
                // 9p-only: QEMU serves the shares built-in,
                // there is no daemon to supervise. Dry-run
                // still shows the plan; execute refuses
                // rather than pretend to hold something.
                if !execute {
                    print_block(&render_plan(spec));
                    println!(
                        "note: every shared folder uses 9p, which QEMU serves \
                         built-in; no virtiofsd daemon to supervise"
                    );
                    println!("dry run: nothing spawned (pass --execute to serve)");
                    return ExitCode::SUCCESS;
                }
                eprintln!(
                    "refused: VM {name:?} has only 9p shared folders, which QEMU \
                     serves built-in; there is no virtiofsd daemon to supervise, \
                     so serve --execute would hold nothing (start the VM with \
                     vm-run --registry instead)"
                );
                return ExitCode::from(1);
            }
            let binary = match virtiofsd {
                Some(path) => Some(path),
                None => detect_virtiofsd(&ProbeRoots::from_env().path_dirs),
            };
            if !execute {
                for argv in &argvs {
                    println!("would spawn: {}", argv.join(" "));
                }
                match &binary {
                    Some(path) => println!("virtiofsd binary: {}", path.display()),
                    None => {
                        println!("virtiofsd binary: not found on PATH or in libexec (unavailable)")
                    }
                }
                println!(
                    "would hold {} virtiofsd daemon(s) for {}s, then stop them \
                     and remove their sockets",
                    argvs.len(),
                    timeout_secs.unwrap_or(30)
                );
                println!("dry run: nothing spawned (pass --execute to serve)");
                return ExitCode::SUCCESS;
            }
            let Some(binary) = binary else {
                eprintln!(
                    "unavailable: virtiofsd not found on PATH or in libexec; \
                     nothing spawned (pass --virtiofsd PATH to pin one)"
                );
                return ExitCode::from(1);
            };
            // spawn_all re-validates the pinned binary
            // (absolute, executable, named virtiofsd) and
            // every argv shape before spawning anything.
            let mut supervisor =
                match DaemonSupervisor::spawn_all(&argvs, &binary, Duration::from_secs(10)) {
                    Ok(supervisor) => supervisor,
                    Err(e) => {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                };
            let hold = Duration::from_secs(timeout_secs.unwrap_or(30));
            println!(
                "virtiofsd serving {} daemon(s) for VM {name:?}; holding for {:?}",
                supervisor.len(),
                hold
            );
            std::thread::sleep(hold);
            supervisor.stop();
            println!("virtiofsd stopped; sockets removed");
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

/// Print a core-rendered report, guaranteeing exactly the
/// renderer's text plus a terminating newline.
fn print_rendered(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}

/// `vm disk <registry.txt> <name> plan|status|inspect|
/// snapshot-create <snap>|snapshot-revert <snap>|
/// snapshot-delete <snap>|clone <dest.qcow2>|resize <gib>
/// [--image-registry FILE --state stopped [--execute]]` —
/// managed disk bridge for a registered VM: resolve the
/// saved spec's disk path instead of making the operator
/// retype it (and its image-registry id) for raw
/// `image snapshot-*|clone|resize`. `plan`/`status`/
/// `inspect` are read-only probes of that path. Mutating
/// actions require `--image-registry FILE` holding an
/// entry for the exact spec disk path (snapshots are
/// resolved by name within that image) plus the operator's
/// `--state stopped` assertion — the stopped state is
/// asserted, never probed — and are dry-run unless
/// `--execute`, delegating to the same vmimage plans,
/// guarded executor, and registry write-back as the raw
/// image CLI. All argument validation is strict (exit 2)
/// and happens before either registry is read.
fn vm_disk_cli(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    let read_only = matches!(action.as_str(), "plan" | "status" | "inspect");
    let mutating = matches!(
        action.as_str(),
        "snapshot-create" | "snapshot-revert" | "snapshot-delete" | "clone" | "resize"
    );
    if !read_only && !mutating {
        return usage();
    }
    // Strict flag/positional parse before any registry read
    // (same rule as vm control / vm guest).
    let mut positional: Vec<&str> = Vec::new();
    let mut image_registry: Option<&str> = None;
    let mut state: Option<&str> = None;
    let mut execute = false;
    let rest = &args[5..];
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--execute" => {
                if execute {
                    eprintln!("--execute given twice");
                    return usage();
                }
                execute = true;
            }
            "--image-registry" => {
                if image_registry.is_some() {
                    eprintln!("--image-registry given twice");
                    return usage();
                }
                match rest
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                {
                    Some(v) => image_registry = Some(v.as_str()),
                    None => return usage(),
                }
                i += 1;
            }
            "--state" => {
                if state.is_some() {
                    eprintln!("--state given twice");
                    return usage();
                }
                match rest
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                {
                    Some(v) => state = Some(v.as_str()),
                    None => return usage(),
                }
                i += 1;
            }
            flag if flag.starts_with("--") => {
                eprintln!("unknown flag {flag}");
                return usage();
            }
            other => positional.push(other),
        }
        i += 1;
    }
    // Flag/action matrix: the mutating flags belong only to
    // mutating actions, and there --image-registry plus an
    // exact `--state stopped` assertion are required.
    if read_only && (image_registry.is_some() || state.is_some() || execute) {
        eprintln!(
            "--image-registry/--state/--execute apply only to \
             snapshot-create|snapshot-revert|snapshot-delete|clone|resize"
        );
        return usage();
    }
    if mutating && image_registry.is_none() {
        eprintln!("{action} requires --image-registry FILE");
        return usage();
    }
    if mutating && state != Some("stopped") {
        eprintln!("{action} requires --state stopped (the stopped state is operator-asserted)");
        return usage();
    }
    let operand: Option<&str> = match (read_only, positional.as_slice()) {
        (true, []) => None,
        (false, [one]) if !one.is_empty() => Some(one),
        _ => return usage(),
    };
    // Operand shape is validated here too, before any
    // registry read: snapshot names use the vmimage rule,
    // resize takes a canonical positive GiB count.
    let mut resize_gib: Option<u32> = None;
    match action.as_str() {
        "snapshot-create" | "snapshot-revert" | "snapshot-delete" => {
            if !valid_snapshot_name(operand.unwrap_or_default()) {
                eprintln!("invalid snapshot name {:?}", operand.unwrap_or_default());
                return usage();
            }
        }
        "resize" => {
            let raw = operand.unwrap_or_default();
            let parsed = raw.parse::<u32>().ok().filter(|gib| *gib > 0);
            match parsed {
                Some(gib) if gib.to_string() == raw => resize_gib = Some(gib),
                _ => {
                    eprintln!("resize <gib> must be a canonical positive integer");
                    return usage();
                }
            }
        }
        _ => {}
    }

    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };

    if read_only {
        let report = probe_vm_disk(spec);
        let ready = matches!(report.state, VmDiskState::Ready);
        match action.as_str() {
            "plan" => {
                print_rendered(&render_vm_disk_plan(spec, &report));
                ExitCode::SUCCESS
            }
            "status" => {
                print_rendered(&render_vm_disk_status(&report));
                if ready {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            _ => {
                // inspect: status plus the inspection detail
                // behind the verdict.
                print_rendered(&render_vm_disk_status(&report));
                if let Some(got) = &report.inspection {
                    println!("path: {}", got.path.display());
                    println!(
                        "format: {}{}",
                        got.format.label(),
                        if got.format_verified {
                            " (verified by header)"
                        } else {
                            " (by extension only)"
                        }
                    );
                    println!("size on disk: {} bytes", got.size_on_disk_bytes);
                    if let Some(h) = &got.qcow2 {
                        println!("qcow2 version: {}", h.version);
                        println!(
                            "virtual size: {} GiB",
                            h.virtual_size_bytes / (1024 * 1024 * 1024)
                        );
                        println!("internal snapshots: {}", h.internal_snapshots);
                        if let Some(backing) = &h.backing_file {
                            println!("backing file: {backing}");
                        }
                    }
                    for w in &got.warnings {
                        println!("warning: {w}");
                    }
                }
                if ready {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
        }
    } else {
        let image_registry_file = image_registry.expect("required above");
        let (mut images, skipped, existed) =
            match load_image_registry_file(std::path::Path::new(image_registry_file)) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read registry {image_registry_file}: {e}");
                    return ExitCode::from(1);
                }
            };
        if !existed {
            eprintln!("cannot read registry {image_registry_file}: does not exist");
            return ExitCode::from(1);
        }
        if skipped > 0 {
            println!("warning: {skipped} registry line(s) skipped as invalid");
        }
        // Exact-path resolution first: an unregistered disk
        // (or unknown snapshot name) is refused with the
        // core remedy before qemu-img is even probed.
        let image = match resolve_registered_image(&images, spec) {
            Ok(image) => image.clone(),
            Err(e) => {
                eprintln!("refused: {e}");
                return ExitCode::from(1);
            }
        };
        let snapshot = match action.as_str() {
            "snapshot-revert" | "snapshot-delete" => {
                match resolve_registered_snapshot(&images, &image.id, operand.unwrap_or_default()) {
                    Ok(snapshot) => Some(snapshot.clone()),
                    Err(e) => {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            _ => None,
        };
        let tools = probe_tools(&roots.path_dirs);
        let Some(qemu_img) = tools.qemu_img.path.as_ref() else {
            eprintln!("{}", tools.qemu_img.describe());
            return ExitCode::from(1);
        };
        let qemu_img = qemu_img.to_string_lossy().into_owned();
        // Registry write-back action, applied only after
        // exit 0, exactly as the raw image CLI does.
        enum WriteBack {
            None,
            AddSnapshot(Snapshot),
            RemoveSnapshot(String),
        }
        let mut write_back = WriteBack::None;
        let plan: Result<ImagePlan, Vec<String>> = match action.as_str() {
            "snapshot-create" => {
                let snap_name = operand.unwrap_or_default();
                let snap = Snapshot {
                    id: format!("qemu-{}-{snap_name}", image.id),
                    image_id: image.id.clone(),
                    name: snap_name.to_string(),
                    parent: None,
                    kind: SnapshotKind::Internal,
                    overlay_path: None,
                    created_unix: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    description: "created via crabby-compat vm disk snapshot-create".into(),
                };
                let plan = plan_snapshot_create(&image, &snap, VmState::Stopped, &qemu_img);
                if plan.is_ok() {
                    write_back = WriteBack::AddSnapshot(snap);
                }
                plan
            }
            "snapshot-revert" => plan_snapshot_revert(
                &images,
                &snapshot.expect("resolved above").id,
                VmState::Stopped,
                &qemu_img,
            ),
            "snapshot-delete" => {
                let snapshot_id = snapshot.expect("resolved above").id;
                let plan = plan_snapshot_delete(&images, &snapshot_id, VmState::Stopped, &qemu_img);
                if plan.is_ok() {
                    write_back = WriteBack::RemoveSnapshot(snapshot_id);
                }
                plan
            }
            "clone" => plan_clone_image(
                &image,
                &PathBuf::from(operand.unwrap_or_default()),
                VmState::Stopped,
                &qemu_img,
            ),
            "resize" => plan_resize_image(
                &image,
                resize_gib.expect("validated above"),
                VmState::Stopped,
                &qemu_img,
            ),
            _ => return usage(),
        };
        let plan = match plan {
            Ok(plan) => plan,
            Err(errors) => {
                for e in &errors {
                    eprintln!("refused: {e}");
                }
                return ExitCode::from(1);
            }
        };
        for step in &plan.steps {
            println!("step: {step}");
        }
        for w in &plan.warnings {
            println!("warning: {w}");
        }
        let mode = if execute {
            ExecMode::Execute
        } else {
            ExecMode::DryRun
        };
        match execute_image_plan(&plan, mode) {
            Ok(outcome) => {
                print_outcome(&outcome);
                let code = outcome_exit_code(&outcome);
                if execute && code == ExitCode::SUCCESS {
                    let changed = match write_back {
                        WriteBack::None => false,
                        WriteBack::AddSnapshot(snap) => match images.add_snapshot(snap) {
                            Ok(()) => true,
                            Err(e) => {
                                eprintln!(
                                    "warning: snapshot created but registry not updated: {e}"
                                );
                                false
                            }
                        },
                        WriteBack::RemoveSnapshot(id) => match images.remove_snapshot(&id) {
                            Ok(_) => true,
                            Err(e) => {
                                eprintln!(
                                    "warning: snapshot deleted but registry not updated: {e}"
                                );
                                false
                            }
                        },
                    };
                    if changed {
                        match save_image_registry_file(
                            std::path::Path::new(image_registry_file),
                            &images,
                        ) {
                            Ok(()) => println!("registry updated: {image_registry_file}"),
                            Err(e) => eprintln!("warning: cannot write registry: {e}"),
                        }
                    }
                } else if !execute {
                    println!("dry run: nothing executed (pass --execute to run qemu-img)");
                }
                code
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        }
    }
}

/// `vm network <registry.txt> <name> plan|status` — managed
/// network view for a registered VM, the counterpart of
/// `vm control`/`vm guest` for the saved spec's network mode:
/// resolve the mode from the registry and print the QEMU
/// netdev argv fragments and exposure class it plans, instead
/// of making the operator re-derive them from `vm-plan`
/// output. Both actions are read-only and take no flags.
/// `status` reports the same configured mode/exposure plus an
/// honest runtime line: QEMU owns the netdev and nothing
/// about its live state is recorded anywhere this command can
/// read, so there is no live probe to run — it does not
/// connect or bind anything and never fakes one. Every mode
/// is a valid configured state (`off` included), so a spec
/// that resolves exits 0 for both actions.
fn vm_network_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    // Validate everything before reading the registry, so a
    // malformed invocation never opens it (same rule as
    // vm control/guest): no flags are defined, so any extra
    // positional or flag — unknown or repeated — is refused.
    if registry_file.starts_with("--") || name.starts_with("--") || args.len() > 5 {
        return usage();
    }
    if !matches!(action.as_str(), "plan" | "status") {
        return usage();
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, existed) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    if !existed {
        eprintln!(
            "refused: no VM registry at {}; register a VM first with \
             `vm registry add {} <name> --disk FILE [--network nat|host-only|off]` \
             (this command never creates the registry file)",
            file.display(),
            file.display()
        );
        return ExitCode::from(1);
    }
    let Some(spec) = registry.get(name) else {
        eprintln!(
            "refused: no VM named {name:?} in {}; register it with \
             `vm registry add {} {name} --disk FILE [--network nat|host-only|off]`, \
             or list registered VMs with `vm registry list {}`",
            file.display(),
            file.display(),
            file.display()
        );
        return ExitCode::from(1);
    };
    let plan = crabby_compat::vm_network::network_plan(spec.network);
    println!("vm: {} ({})", spec.name, spec.guest.label());
    println!("network mode: {}", plan.mode_word);
    println!("exposure: {}", plan.exposure);
    println!("qemu argv:");
    for fragment in &plan.argv {
        println!("  {fragment}");
    }
    for note in &plan.notes {
        println!("note: {note}");
    }
    if action == "status" {
        println!(
            "runtime: not observable from the registry — QEMU owns the \
             netdev and nothing about its live state is recorded, so \
             this is the configured mode/exposure only; status does \
             not connect or bind anything to probe it"
        );
    }
    ExitCode::SUCCESS
}

/// `vm firmware <registry.txt> <name>
/// plan|status|init-vars|reset-vars ...` — managed OVMF
/// code/vars bridge for a registered VM, the counterpart of
/// `vm control`/`vm guest` for the saved spec's firmware:
/// resolve the registered code/vars paths instead of making
/// the operator retype them. `plan`/`status` are read-only
/// (status exits 0 only when both files are ready);
/// `init-vars` copies a vars template to a missing per-VM
/// vars file and `reset-vars` replaces an existing one,
/// both dry-run unless `--execute`. Reset additionally
/// requires `--state stopped`: replacing vars under a
/// running guest would corrupt its boot entries, and the
/// stopped state is operator-asserted (nothing here can
/// prove QEMU is not running). A spec registered without
/// firmware is refused with the core remedy. Arguments are
/// validated strictly (usage, exit 2) before the registry
/// is read, same rule as `vm control`/`vm guest`.
fn vm_firmware_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.is_empty()
        || registry_file.starts_with("--")
        || name.is_empty()
        || name.starts_with("--")
    {
        return usage();
    }
    if !matches!(
        action.as_str(),
        "plan" | "status" | "init-vars" | "reset-vars"
    ) {
        return usage();
    }
    // Strict flag parse: known flags only, each at most
    // once, values present, non-empty, and not swallowing
    // the next flag; no extra positionals.
    let rest = &args[5..];
    let mut template: Option<&str> = None;
    let mut state: Option<&str> = None;
    let mut execute = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--template" | "--state" => {
                let slot = if rest[i] == "--template" {
                    &mut template
                } else {
                    &mut state
                };
                if slot.is_some() {
                    return usage();
                }
                let Some(value) = rest.get(i + 1).map(String::as_str) else {
                    return usage();
                };
                if value.is_empty() || value.starts_with("--") {
                    return usage();
                }
                *slot = Some(value);
                i += 1;
            }
            "--execute" => {
                if execute {
                    return usage();
                }
                execute = true;
            }
            _ => return usage(),
        }
        i += 1;
    }
    // Flag/action matrix: plan/status take no flags at
    // all; init-vars needs a template and forbids --state
    // (nothing is replaced, so no stopped assertion);
    // reset-vars needs a template plus exactly
    // `--state stopped`.
    let matrix_ok = match action.as_str() {
        "plan" | "status" => template.is_none() && state.is_none() && !execute,
        "init-vars" => template.is_some() && state.is_none(),
        "reset-vars" => template.is_some() && state == Some("stopped"),
        _ => false,
    };
    if !matrix_ok {
        return usage();
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let fw = match firmware_from_spec(spec) {
        Ok(fw) => fw,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    match action.as_str() {
        "plan" => {
            let status = probe_firmware(fw);
            print_rendered(&render_firmware_plan(name, fw, &status));
            ExitCode::SUCCESS
        }
        "status" => {
            let status = probe_firmware(fw);
            print_rendered(&render_firmware_status(name, fw, &status));
            if status.all_ready() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "init-vars" | "reset-vars" => {
            let template = std::path::Path::new(template.expect("matrix checked above"));
            let outcome = if action == "init-vars" {
                init_vars(fw, template, execute)
            } else {
                reset_vars(fw, template, execute)
            };
            match outcome {
                Ok(vars_action) => {
                    print_rendered(&vars_action.render(action));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => usage(),
    }
}

/// `vm resources <registry.txt> <name> plan|status
/// [--meminfo PATH] [--kvm-path PATH]` — read-only host
/// resource fit report for a registered VM: probe the
/// host CPU count, total/available RAM (bounded
/// `/proc/meminfo` read), and KVM device presence, then
/// assess the saved spec's vCPUs, RAM, and KVM want
/// against that snapshot. The KVM path is only ever
/// inspected by metadata — never opened — and a symlink
/// or non-character-device there is reported, not
/// followed into use. `--meminfo`/`--kvm-path` inject
/// fixture or operator-chosen probe paths instead of the
/// `/proc/meminfo` and `/dev/kvm` defaults. `plan` is a
/// report and exits 0 even when the spec does not fit
/// (the problems are printed inside it); `status` prints
/// the same assessment ending in a fit/unfit verdict and
/// exits 0 only when the spec fits. Nothing is created,
/// connected to, or spawned.
fn vm_resources_cli(args: &[String]) -> ExitCode {
    let (Some(registry_file), Some(name), Some(action)) = (args.get(2), args.get(3), args.get(4))
    else {
        return usage();
    };
    if registry_file.starts_with("--") || name.starts_with("--") {
        return usage();
    }
    if !matches!(action.as_str(), "plan" | "status") {
        return usage();
    }
    // Validate the flags before reading the registry, so a
    // malformed invocation never opens it (same rule as
    // vm guest): only --meminfo/--kvm-path, each at most
    // once, each with a non-empty, non-flag value, and no
    // extra arguments.
    let mut meminfo: Option<&str> = None;
    let mut kvm_path: Option<&str> = None;
    let mut rest = &args[5..];
    while !rest.is_empty() {
        let [flag, value, tail @ ..] = rest else {
            return usage();
        };
        if value.is_empty() || value.starts_with("--") {
            return usage();
        }
        let slot = match flag.as_str() {
            "--meminfo" => &mut meminfo,
            "--kvm-path" => &mut kvm_path,
            _ => return usage(),
        };
        if slot.is_some() {
            return usage();
        }
        *slot = Some(value.as_str());
        rest = tail;
    }
    let file = PathBuf::from(registry_file);
    let (registry, skipped, _) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    let Some(spec) = registry.get(name) else {
        eprintln!("refused: no VM named {name:?} in {}", file.display());
        return ExitCode::from(1);
    };
    let host = probe_host_resources(
        std::path::Path::new(meminfo.unwrap_or("/proc/meminfo")),
        std::path::Path::new(kvm_path.unwrap_or("/dev/kvm")),
    );
    let print_report = |text: String| {
        print!("{text}");
        if !text.ends_with('\n') {
            println!();
        }
    };
    match action.as_str() {
        "plan" => {
            print_report(render_resource_plan(spec, &host));
            ExitCode::SUCCESS
        }
        _ => {
            let fit = assess_resources(spec, &host).is_fit();
            print_report(render_resource_status(spec, &host));
            if fit {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}

/// `profile show <store.txt> <id> [--prefix-registry FILE]`:
/// read-only readiness for one stored profile (profile_status).
/// Arguments are validated strictly before either file is read,
/// so a malformed invocation never opens the store or registry.
/// A missing store/registry exits 1 and is never created;
/// corrupt lines are warned and skipped, mirroring the other
/// profile/registry commands. Detection is presence-only, so a
/// ready verdict is not proof the program launches. Exit 0 only
/// when the profile is ready.
fn profile_show_cli(args: &[String], roots: &ProbeRoots) -> ExitCode {
    let mut positional: Vec<&str> = Vec::new();
    let mut prefix_registry: Option<PathBuf> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--prefix-registry" => {
                if prefix_registry.is_some() {
                    eprintln!("--prefix-registry given twice");
                    return usage();
                }
                // A flag-like value is refused, never swallowed:
                // `--prefix-registry --bogus` is a usage error,
                // not a registry file named `--bogus`.
                let Some(value) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
                    eprintln!("--prefix-registry needs a value");
                    return usage();
                };
                prefix_registry = Some(PathBuf::from(value));
                i += 1;
            }
            flag if flag.starts_with("--") => {
                eprintln!("unknown flag {flag}");
                return usage();
            }
            other => positional.push(other),
        }
        i += 1;
    }
    let [store_arg, id] = positional.as_slice() else {
        return usage();
    };
    let file = PathBuf::from(store_arg);
    let (store, skipped, existed) = match load_profile_store_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt profile line(s) skipped");
    }
    if !existed {
        eprintln!(
            "refused: no profile store at {} (profile show never creates it)",
            file.display()
        );
        return ExitCode::from(1);
    }
    let Some(profile) = store.profiles().iter().find(|p| p.id == *id) else {
        eprintln!(
            "refused: no profile {id:?} in the store (see `profile list {}`)",
            file.display()
        );
        return ExitCode::from(1);
    };
    // The registry, when named, is loaded even if the profile
    // pins no prefix: a missing/corrupt registry the caller
    // explicitly pointed at must not pass silently.
    let registry = match &prefix_registry {
        Some(registry_file) => {
            let (registry, skipped, existed) = match load_registry_file(registry_file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("refused: {e}");
                    return ExitCode::from(1);
                }
            };
            if skipped > 0 {
                eprintln!("warning: {skipped} corrupt registry line(s) skipped");
            }
            if !existed {
                eprintln!(
                    "refused: no prefix registry at {} (profile show never creates it)",
                    registry_file.display()
                );
                return ExitCode::from(1);
            }
            Some(registry)
        }
        None => None,
    };
    let prefix_check = match (&profile.settings.prefix_id, &registry) {
        (Some(prefix_id), Some(registry)) => Some(match registry.get(prefix_id) {
            Some(entry) => PrefixCheck::Found {
                path: entry.path.display().to_string(),
                health: inspect_prefix(&entry.path).health.label(),
            },
            None => PrefixCheck::MissingFromRegistry,
        }),
        (Some(_), None) => Some(PrefixCheck::NotChecked),
        (None, _) => None,
    };
    let detected: Vec<DetectedRuntimeSummary> = detect_runtimes(roots)
        .iter()
        .map(DetectedRuntimeSummary::from_install)
        .collect();
    let status = assess_profile(profile, &detected, prefix_check.as_ref());
    let rendered = render_profile_status(profile, &status, &detected, prefix_check.as_ref());
    print!("{rendered}");
    if !rendered.ends_with('\n') {
        println!();
    }
    if status.is_ready() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// `vm clone <registry.txt> <name> <new-name> --disk FILE
/// [--strip-unique] [--execute]` — clone a registered spec
/// under a new name pointing at a new disk. Spec only: the
/// disk image itself is never copied (that is `image clone`
/// territory, against the image registry). Dry run unless
/// `--execute`, which registers the clone spec and saves the
/// registry; a missing registry is refused, never created.
/// Arguments are validated strictly (exit 2) before the
/// registry is read, same rule as `vm control`/`vm guest`.
fn vm_clone_cli(args: &[String]) -> ExitCode {
    let mut positional: Vec<&str> = Vec::new();
    let mut disk: Option<&str> = None;
    let mut strip_unique = false;
    let mut execute = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--disk" => {
                if disk.is_some() {
                    return usage();
                }
                let Some(v) = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                else {
                    return usage();
                };
                disk = Some(v);
                i += 1;
            }
            "--strip-unique" => {
                if strip_unique {
                    return usage();
                }
                strip_unique = true;
            }
            "--execute" => {
                if execute {
                    return usage();
                }
                execute = true;
            }
            flag if flag.starts_with("--") => {
                eprintln!("unknown flag {flag}");
                return usage();
            }
            other => positional.push(other),
        }
        i += 1;
    }
    let (Some(registry_file), Some(name), Some(new_name)) =
        (positional.first(), positional.get(1), positional.get(2))
    else {
        return usage();
    };
    if positional.len() > 3 {
        return usage();
    }
    let Some(disk) = disk else {
        eprintln!("--disk FILE is required (the clone spec points at it; nothing is copied)");
        return usage();
    };
    let file = PathBuf::from(registry_file);
    let (mut registry, skipped, existed) = match load_vm_registry_file(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if skipped > 0 {
        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
    }
    if !existed {
        eprintln!(
            "refused: no VM registry file at {}; register a VM first with \
             vm registry add (clone never creates the registry)",
            file.display()
        );
        return ExitCode::from(1);
    }
    let Some(source) = registry.get(name).cloned() else {
        eprintln!(
            "refused: no VM named {name:?} in {}; run vm registry list {} \
             to see the registered VMs",
            file.display(),
            file.display()
        );
        return ExitCode::from(1);
    };
    // Duplicate new name is refused before anything is
    // planned or written, dry run included; registry.add
    // would refuse it too, but only after a dry run had
    // already printed a plan that cannot land.
    if registry.get(new_name).is_some() {
        eprintln!(
            "refused: a VM named {new_name:?} is already registered in {}; \
             remove it first or pick another new name",
            file.display()
        );
        return ExitCode::from(1);
    }
    let plan = match plan_vm_clone(&source, new_name, std::path::Path::new(disk), strip_unique) {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if execute {
        if let Err(e) = registry.add(plan.spec.clone()) {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
        if let Err(e) = save_vm_registry_file(&file, &registry) {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    }
    let text = render_vm_clone(name, &plan, execute);
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    ExitCode::SUCCESS
}

/// A profile id as typed on the command line: non-empty, no
/// whitespace or control characters, no leading `-` (which
/// would read as a flag).
fn valid_profile_id_arg(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !id.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `profile copy <src-store.txt> <id> <dst-store.txt>
/// [--as NEWID] [--execute]`: copy one profile between stores
/// (profile_copy.rs). Dry run by default: prints the plan and
/// writes nothing — a missing destination is not created and
/// an existing one stays byte-for-byte unchanged. `--execute`
/// adds the planned profile to the destination store and saves
/// only that file (creating it if needed); the source is never
/// written, so copying within one store needs `--as` to avoid
/// the id collision. Env values are never printed.
fn profile_copy_cli(args: &[String]) -> ExitCode {
    // Strict validation before any file is read, so a malformed
    // invocation never opens either store.
    let (Some(src), Some(id), Some(dst)) = (args.get(2), args.get(3), args.get(4)) else {
        return usage();
    };
    if src.starts_with("--") || dst.starts_with("--") || !valid_profile_id_arg(id) {
        return usage();
    }
    let mut as_id: Option<&str> = None;
    let mut execute = false;
    let mut i = 5;
    while i < args.len() {
        match args[i].as_str() {
            "--execute" => {
                if execute {
                    eprintln!("repeated flag --execute");
                    return usage();
                }
                execute = true;
                i += 1;
            }
            "--as" => {
                if as_id.is_some() {
                    eprintln!("repeated flag --as");
                    return usage();
                }
                let Some(value) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
                    eprintln!("--as needs a value");
                    return usage();
                };
                if !valid_profile_id_arg(value) {
                    return usage();
                }
                as_id = Some(value);
                i += 2;
            }
            _ => return usage(),
        }
    }
    let src_path = PathBuf::from(src);
    let dst_path = PathBuf::from(dst);
    let (src_store, src_skipped, src_existed) = match load_profile_store_file(&src_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if !src_existed {
        eprintln!(
            "refused: no profile store at {} (source is never created)",
            src_path.display()
        );
        return ExitCode::from(1);
    }
    if src_skipped > 0 {
        eprintln!("warning: {src_skipped} corrupt profile line(s) skipped in source store");
    }
    let (mut dst_store, dst_skipped, _dst_existed) = match load_profile_store_file(&dst_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if dst_skipped > 0 {
        eprintln!("warning: {dst_skipped} corrupt profile line(s) skipped in destination store");
    }
    let plan = match plan_profile_copy(&src_store, id, &dst_store, as_id) {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("refused: {e}");
            return ExitCode::from(1);
        }
    };
    if !execute {
        let text = render_profile_copy_plan(&plan, src, dst, false);
        print!("{text}");
        if !text.ends_with('\n') {
            println!();
        }
        return ExitCode::SUCCESS;
    }
    // Render before the profile moves into the store; print
    // only after the save succeeds so the report never claims
    // a copy that did not land.
    let text = render_profile_copy_plan(&plan, src, dst, true);
    let copied_id = plan.profile.id.clone();
    if let Err(e) = dst_store.add(plan.profile) {
        eprintln!("refused: {e}");
        return ExitCode::from(1);
    }
    if let Err(e) = save_profile_store_file(&dst_path, &dst_store) {
        eprintln!("refused: {e}");
        return ExitCode::from(1);
    }
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    println!("copied profile {copied_id:?} to {}", dst_path.display());
    ExitCode::SUCCESS
}

/// `gaming status <settings.txt> [--game <exe>]`: read-only
/// readiness report over the same bounded read + parser path as
/// `gaming import`. Strict argument validation (usage, exit 2)
/// runs before the settings file is touched; a missing or
/// unparseable file and a not-ready assessment exit 1. Nothing
/// is written or launched.
fn gaming_status_cli(args: &[String]) -> ExitCode {
    let Some(file) = args.first() else {
        return usage();
    };
    if file.is_empty() || file.starts_with("--") {
        eprintln!("gaming status needs a settings file path");
        return usage();
    }
    let mut game: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--game" => {
                if game.is_some() {
                    eprintln!("repeated flag --game");
                    return usage();
                }
                match args.get(i + 1) {
                    Some(exe) if !exe.is_empty() && !exe.starts_with("--") => {
                        game = Some(exe.clone());
                        i += 1;
                    }
                    _ => {
                        eprintln!("--game needs an executable name");
                        return usage();
                    }
                }
            }
            other if other.starts_with("--") => {
                eprintln!("unknown flag {other}");
                return usage();
            }
            other => {
                eprintln!("unexpected argument {other}");
                return usage();
            }
        }
        i += 1;
    }
    let text = match read_bounded_text(std::path::Path::new(file), MAX_TEXT_INPUT_BYTES) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {file}: {e}");
            return ExitCode::from(1);
        }
    };
    let import = match parse_gaming_compat(&text) {
        Ok(v) => v,
        Err(errors) => {
            for e in &errors {
                eprintln!("refused: {e}");
            }
            return ExitCode::from(1);
        }
    };
    let assessment = assess_gaming(&import);
    let shown = render_gaming_status(&import, &assessment, game.as_deref());
    print!("{shown}");
    if !shown.ends_with('\n') {
        println!();
    }
    match &game {
        None => {
            if assessment.is_ready() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(exe) => match resolve_game(&import, exe) {
            None => {
                println!(
                    "no game assignment for {exe}: check the executable \
                     name, or add an assignment for it in Settings"
                );
                ExitCode::from(1)
            }
            Some(resolved) => {
                if resolved.profile.is_some() && assessment.is_ready() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
        },
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// QMP plan/exec positional arity: snapshot commands take a
/// required `<tag>` and an optional `[vmstate]`; every other
/// command takes neither. `extra` counts positionals after
/// the command name. Excess or missing positionals are a
/// usage error (rc2), never silently ignored or defaulted.
fn qmp_positional_arity_ok(command: &str, extra: usize) -> bool {
    match command {
        "snapshot-save" | "snapshot-load" | "snapshot-delete" => (1..=2).contains(&extra),
        "capabilities" | "query-status" | "stop" | "cont" | "powerdown" | "quit" => extra == 0,
        _ => false,
    }
}

/// The value of `--password-file` at `args[i]`: a following
/// `--flag` is not a path and must not be swallowed as one
/// (the flag is then missing its value — a usage error).
fn password_file_value(args: &[String], i: usize) -> Option<&str> {
    args.get(i + 1)
        .map(String::as_str)
        .filter(|v| !v.starts_with("--"))
}

/// `spice plan --port` and `--socket` are alternative listen
/// modes; giving both (in either order) conflicts instead of
/// the later one silently winning.
fn spice_listen_conflict(seen: &[&str], flag: &str) -> bool {
    (flag == "--port" && seen.contains(&"--socket"))
        || (flag == "--socket" && seen.contains(&"--port"))
}

#[cfg(test)]
mod qmp_spice_arg_tests {
    use super::{password_file_value, qmp_positional_arity_ok, spice_listen_conflict};

    #[test]
    fn qmp_arity_is_per_command() {
        for cmd in ["snapshot-save", "snapshot-load", "snapshot-delete"] {
            assert!(!qmp_positional_arity_ok(cmd, 0), "{cmd} needs a tag");
            assert!(qmp_positional_arity_ok(cmd, 1), "{cmd} tag only");
            assert!(qmp_positional_arity_ok(cmd, 2), "{cmd} tag + vmstate");
            assert!(!qmp_positional_arity_ok(cmd, 3), "{cmd} excess");
        }
        for cmd in [
            "capabilities",
            "query-status",
            "stop",
            "cont",
            "powerdown",
            "quit",
        ] {
            assert!(qmp_positional_arity_ok(cmd, 0), "{cmd} bare");
            assert!(!qmp_positional_arity_ok(cmd, 1), "{cmd} takes no tag");
            assert!(!qmp_positional_arity_ok(cmd, 2), "{cmd} takes no vmstate");
        }
        assert!(!qmp_positional_arity_ok("bogus", 0));
        assert!(!qmp_positional_arity_ok("set-password", 0));
    }

    #[test]
    fn password_file_value_refuses_flag_like_values() {
        let args: Vec<String> = ["--password-file", "/run/ticket"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(password_file_value(&args, 0), Some("/run/ticket"));
        for bad in ["--keep-connected", "--execute", "--"] {
            let args: Vec<String> = ["--password-file", bad]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert_eq!(password_file_value(&args, 0), None, "{bad}");
        }
        let args: Vec<String> = vec!["--password-file".to_string()];
        assert_eq!(password_file_value(&args, 0), None);
    }

    #[test]
    fn spice_port_and_socket_conflict_either_order() {
        assert!(spice_listen_conflict(&["--port"], "--socket"));
        assert!(spice_listen_conflict(&["--socket"], "--port"));
        assert!(!spice_listen_conflict(&["--port"], "--guest"));
        assert!(!spice_listen_conflict(&[], "--port"));
        assert!(!spice_listen_conflict(&[], "--socket"));
    }
}

#[cfg(test)]
mod guest_agent_arg_tests {
    use super::{
        caps, parse_caps_list, parse_file_max_mib, parse_window_control_request,
        WindowControlRequest, MAX_FILE_BYTES, MAX_WINDOW_CONTROL_REQUESTS,
    };

    #[test]
    fn caps_list_accepts_file_token_and_refuses_bad_lists() {
        assert_eq!(parse_caps_list("file"), Some(caps::FILE_TRANSFER));
        assert_eq!(
            parse_caps_list("windows,heartbeat,file"),
            Some(caps::WINDOWS | caps::HEARTBEAT | caps::FILE_TRANSFER)
        );
        for bad in [
            "",
            "file,file",
            "windows,windows",
            "bogus",
            "file,",
            ",file",
        ] {
            assert_eq!(parse_caps_list(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn caps_list_accepts_window_control_token() {
        assert_eq!(
            parse_caps_list("windows,window-control"),
            Some(caps::WINDOWS | caps::WINDOW_CONTROL)
        );
        assert_eq!(parse_caps_list("window-control,window-control"), None);
    }

    #[test]
    fn window_control_request_parsing_is_strict() {
        let empty: &[WindowControlRequest] = &[];
        assert_eq!(
            parse_window_control_request("--focus-window", "7", empty),
            Some(WindowControlRequest::Focus(7))
        );
        assert_eq!(
            parse_window_control_request("--close-window", "4294967295", empty),
            Some(WindowControlRequest::Close(u32::MAX))
        );
        // Bad ids: zero, non-decimal, signed, overflow, empty.
        for bad in [
            "0",
            "00",
            "-1",
            "+7",
            "0x7",
            "7.0",
            " 7",
            "7 ",
            "",
            "4294967296",
            "abc",
        ] {
            assert_eq!(
                parse_window_control_request("--focus-window", bad, empty),
                None,
                "{bad:?}"
            );
            assert_eq!(
                parse_window_control_request("--close-window", bad, empty),
                None,
                "{bad:?}"
            );
        }
        // Unknown flag (the guest-side client accepts neither
        // flag at all; its parser falls through to usage).
        assert_eq!(parse_window_control_request("--focus", "7", empty), None);
        // Same action + id twice refuses; the other action
        // for the same id is fine.
        let queued = [WindowControlRequest::Focus(7)];
        assert_eq!(
            parse_window_control_request("--focus-window", "7", &queued),
            None
        );
        assert_eq!(
            parse_window_control_request("--close-window", "7", &queued),
            Some(WindowControlRequest::Close(7))
        );
        // Over the total cap refuses.
        let full: Vec<WindowControlRequest> = (1..=MAX_WINDOW_CONTROL_REQUESTS as u32)
            .map(WindowControlRequest::Focus)
            .collect();
        assert_eq!(
            parse_window_control_request("--close-window", "999", &full),
            None
        );
    }

    #[test]
    fn file_max_mib_is_bounded_by_protocol_ceiling() {
        assert_eq!(parse_file_max_mib("1"), Some(1024 * 1024));
        assert_eq!(parse_file_max_mib("512"), Some(MAX_FILE_BYTES));
        for bad in ["0", "513", "-1", "abc", "1.5", ""] {
            assert_eq!(parse_file_max_mib(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod utf8_args_tests {
    use super::utf8_args;
    use std::ffi::OsString;

    #[test]
    fn valid_utf8_args_pass_through() {
        let got = utf8_args([OsString::from("--help"), OsString::from("x")].into_iter()).unwrap();
        assert_eq!(got, vec!["--help".to_string(), "x".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(utf8_args([OsString::from("ok"), bad].into_iter()).is_err());
    }
}

fn main() -> ExitCode {
    let args = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-compat: {e}");
            return usage();
        }
    };
    let roots = ProbeRoots::from_env();
    match args.first().map(String::as_str) {
        Some("detect") => {
            if args.len() != 1 {
                return usage();
            }
            let found = detect_runtimes(&roots);
            if found.is_empty() {
                println!("no Proton/Wine runtime detected");
            }
            for r in &found {
                println!(
                    "{}  [{} via {}]  {}",
                    r.name,
                    r.kind.label(),
                    r.source.label(),
                    r.executable.display()
                );
            }
            match detect_qemu(&roots.path_dirs) {
                Some(q) => println!("QEMU: {}", q.display()),
                None => println!("QEMU: not found on PATH"),
            }
            println!(
                "KVM: {}",
                if std::path::Path::new("/dev/kvm").exists() {
                    "available"
                } else {
                    "not available"
                }
            );
            ExitCode::SUCCESS
        }
        Some("plan") => {
            let Some(program) = args.get(1) else {
                return usage();
            };
            let program = PathBuf::from(program);
            let mut prefix = roots.home.join(".local/share/crabby/compat/default");
            let mut prefix_seen = false;
            let mut choice = RuntimeChoice::Auto;
            let mut choice_seen = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--wine" | "--proton" => {
                        if choice_seen {
                            eprintln!("--wine/--proton given twice");
                            return usage();
                        }
                        choice_seen = true;
                        choice = if args[i] == "--wine" {
                            RuntimeChoice::WineOnly
                        } else {
                            RuntimeChoice::ProtonOnly
                        };
                    }
                    "--prefix" => {
                        if prefix_seen {
                            eprintln!("--prefix given twice");
                            return usage();
                        }
                        prefix_seen = true;
                        i += 1;
                        match args.get(i).filter(|v| !v.starts_with("--")) {
                            Some(p) => prefix = PathBuf::from(p),
                            None => return usage(),
                        }
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            let head = read_head_bytes(&program, 4096);
            let head = &head[..];
            let (kind, arch) = classify_windows_binary(&program, head);
            println!(
                "program: {} ({kind:?}{})",
                program.display(),
                arch.map(|a| format!(", {}", a.label())).unwrap_or_default()
            );
            let mut req = LaunchRequest::new(program, kind, prefix);
            req.program_arch = arch;
            req.choice = choice;
            let installs = detect_runtimes(&roots);
            match build_launch_plan(&req, &installs, None) {
                Ok(plan) => {
                    println!("runtime: {} ({})", plan.runtime_name, plan.runtime_id);
                    for r in &plan.reasons {
                        println!("  why: {r}");
                    }
                    println!("argv (dry run, not executed): {:?}", plan.argv);
                    match &plan.cwd {
                        Some(cwd) => println!("cwd: {}", cwd.display()),
                        None => println!("cwd: (undetermined; executor must choose)"),
                    }
                    for (k, v) in &plan.env {
                        println!("  env {k}={v}");
                    }
                    for c in &plan.checks {
                        println!("  check [{}] {}: {}", c.status.label(), c.label, c.detail);
                    }
                    if plan.is_blocked() {
                        println!("  BLOCKED: preflight found a blocking problem");
                    }
                    for w in &plan.warnings {
                        println!("  warning: {w}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("cannot plan launch: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("probe-plan") => {
            if args.len() > 2 {
                return usage();
            }
            let needle = args.get(1).map(String::as_str).unwrap_or("");
            let installs = detect_runtimes(&roots);
            let mut shown = 0;
            for install in installs.iter().filter(|i| i.id.contains(needle)) {
                shown += 1;
                match plan_version_probe(install) {
                    Ok(plan) => {
                        println!(
                            "{}: argv (dry run, not executed): {:?}",
                            install.name, plan.argv
                        );
                        for (k, v) in &plan.env {
                            println!("  env {k}={v}");
                        }
                        println!("  timeout: {}s", plan.timeout_secs);
                    }
                    Err(unavailable) => {
                        println!("{}: {unavailable}", install.name);
                        match read_proton_version_file(install) {
                            Some(v) => println!("  version file: {v}"),
                            None => println!("  version file: (none found)"),
                        }
                    }
                }
            }
            if shown == 0 {
                println!("no detected runtime matches {needle:?}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Some("vm") if args.get(1).map(String::as_str) == Some("registry") => vm_registry_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("control") => vm_control_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("guest") => vm_guest_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("display") => vm_display_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("looking-glass") => {
            vm_looking_glass_cli(&args, &roots)
        }
        Some("vm") if args.get(1).map(String::as_str) == Some("status") => vm_status_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("tpm") => vm_tpm_cli(&args, &roots),
        Some("vm") if args.get(1).map(String::as_str) == Some("vfio") => {
            vm_vfio_cli(&args, &roots.path_dirs)
        }
        Some("vm") if args.get(1).map(String::as_str) == Some("shared") => vm_shared_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("disk") => vm_disk_cli(&args, &roots),
        Some("vm") if args.get(1).map(String::as_str) == Some("network") => vm_network_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("firmware") => vm_firmware_cli(&args),
        Some("vm") if args.get(1).map(String::as_str) == Some("resources") => {
            vm_resources_cli(&args)
        }
        Some("vm") if args.get(1).map(String::as_str) == Some("clone") => vm_clone_cli(&args),
        Some("vm-plan") => {
            let Some((
                guest,
                guest_seen,
                folders,
                firmware,
                tpm_socket,
                fw_seen,
                vfio_devices,
                vfio_primary,
                looking_glass,
                spice_socket,
                guest_agent_socket,
                qmp_socket,
                rest,
            )) = parse_vm_share_options(&args[1..])
            else {
                return usage();
            };
            let mut registry_file: Option<PathBuf> = None;
            let mut positional: Vec<&String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--registry" {
                    if registry_file.is_some() {
                        return usage();
                    }
                    match rest.get(i + 1).filter(|v| !v.starts_with("--")) {
                        Some(v) => registry_file = Some(PathBuf::from(v)),
                        None => return usage(),
                    }
                    i += 2;
                } else {
                    positional.push(&rest[i]);
                    i += 1;
                }
            }
            if positional.len() > 1 || positional.first().is_some_and(|a| a.starts_with("--")) {
                return usage();
            }
            let name = positional
                .first()
                .map(|s| s.as_str())
                .unwrap_or("windows-apps");
            let spec = if let Some(file) = &registry_file {
                if guest_seen
                    || !folders.is_empty()
                    || fw_seen
                    || !vfio_devices.is_empty()
                    || vfio_primary.is_some()
                    || looking_glass.is_some()
                    || spice_socket.is_some()
                    || guest_agent_socket.is_some()
                    || qmp_socket.is_some()
                    || positional.is_empty()
                {
                    eprintln!(
                    "--registry plans the saved spec as-is: give a VM name, \
                    no --guest/--share-virtiofs/--firmware-*/--tpm-socket/--qmp-socket/--guest-agent-socket/--spice-socket/--looking-glass/--vfio-* overrides"
                    );
                    return usage();
                }
                match load_vm_registry_file(file) {
                    Ok((registry, skipped, _)) => {
                        if skipped > 0 {
                            eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                        }
                        match registry.get(name) {
                            Some(spec) => spec.clone(),
                            None => {
                                eprintln!("refused: no VM named {name:?} in {}", file.display());
                                return ExitCode::from(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                let disk = roots
                    .home
                    .join(format!(".local/share/crabby/vm/{name}.qcow2"));
                let mut spec = SeamlessVmSpec::windows_default(name, disk);
                spec.guest = guest;
                spec.shared_folders = folders;
                spec.vfio_devices = vfio_devices;
                spec.vfio_primary_gpu = vfio_primary;
                spec.looking_glass = looking_glass;
                spec.spice_socket = spice_socket;
                spec.guest_agent_socket = guest_agent_socket;
                spec.qmp_socket = qmp_socket;
                spec.firmware = firmware;
                spec.tpm_socket = tpm_socket;
                spec
            };
            let host = HostCaps::probe(&roots.path_dirs);
            let qemu = detect_qemu(&roots.path_dirs)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "qemu-system-x86_64".into());
            let iommu_groups = if spec.vfio_devices.is_empty() {
                Vec::new()
            } else {
                probe_iommu_groups(std::path::Path::new("/sys"))
            };
            match build_vm_plan_with_iommu(&spec, &host, &qemu, &iommu_groups) {
                Ok(plan) => {
                    println!("seamless VM plan for {name} (dry run, not executed)");
                    println!("argv: {:?}", plan.argv);
                    for d in &plan.daemons {
                        println!("  daemon (spawned by vm-run --execute): {d:?}");
                    }
                    for s in &plan.steps {
                        println!("  step: {s}");
                    }
                    for w in &plan.warnings {
                        println!("  warning: {w}");
                    }
                    ExitCode::SUCCESS
                }
                Err(v) => {
                    for e in &v.errors {
                        eprintln!("error: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }

        Some("tools") => {
            if args.len() != 1 {
                return usage();
            }
            let tools = probe_tools(&roots.path_dirs);
            for line in tools.describe_lines() {
                println!("{line}");
            }
            println!("(probing only; no candidate binary was executed)");
            ExitCode::SUCCESS
        }
        Some("run") => {
            let Some(program) = args.get(1) else {
                return usage();
            };
            let program = PathBuf::from(program);
            // Flags parse before the program is touched, so a
            // repeated/conflicting flag is a usage error (rc2)
            // even when the program path is also bad.
            let mut mode: Option<ExecMode> = None;
            let mut prefix = roots.home.join(".local/share/crabby/compat/default");
            let mut prefix_seen = false;
            let mut timeout: Option<Duration> = None;
            let mut profile_store: Option<PathBuf> = None;
            let mut prog_args: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--execute" | "--dry-run" => {
                        if mode.is_some() {
                            eprintln!("--execute/--dry-run given twice");
                            return usage();
                        }
                        mode = Some(if args[i] == "--execute" {
                            ExecMode::Execute
                        } else {
                            ExecMode::DryRun
                        });
                    }
                    "--profile-store" => {
                        if profile_store.is_some() {
                            eprintln!("--profile-store given twice");
                            return usage();
                        }
                        i += 1;
                        match args.get(i).filter(|v| !v.starts_with("--")) {
                            Some(p) => profile_store = Some(PathBuf::from(p)),
                            None => return usage(),
                        }
                    }
                    "--prefix" => {
                        if prefix_seen {
                            eprintln!("--prefix given twice");
                            return usage();
                        }
                        prefix_seen = true;
                        i += 1;
                        match args.get(i).filter(|v| !v.starts_with("--")) {
                            Some(p) => prefix = PathBuf::from(p),
                            None => return usage(),
                        }
                    }
                    "--timeout-secs" => {
                        if timeout.is_some() {
                            eprintln!("--timeout-secs given twice");
                            return usage();
                        }
                        i += 1;
                        match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                            Some(n) => timeout = Some(Duration::from_secs(n)),
                            None => return usage(),
                        }
                    }
                    "--" => {
                        prog_args.extend(args[i + 1..].iter().cloned());
                        break;
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            let program = match std::fs::canonicalize(&program) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("cannot read {}: {e}", program.display());
                    return ExitCode::from(1);
                }
            };
            let sniffed = match sniff_file(&program) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("cannot sniff {}: {e}", program.display());
                    return ExitCode::from(1);
                }
            };
            let installs = detect_runtimes(&roots);
            let tools = probe_tools(&roots.path_dirs);
            let decision = decide_route(sniffed.clone(), &installs, &tools, host_elf_arch());
            println!("{}: {}", program.display(), sniffed.label());
            println!("route: {}", decision.route.label());
            for r in &decision.reasons {
                println!("  {r}");
            }
            if let Some(store_path) = &profile_store {
                if decision.route != Route::WineOrProton {
                    // Fail closed consistently (Remy, #397): an
                    // explicitly named store that cannot be read
                    // is an error even when this route would not
                    // apply it, never a silent warning-only path.
                    if let Err(e) = load_profile_store_flag(store_path) {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                    println!(
                        "  warning: --profile-store settings apply to Wine/Proton launches only; \
                         not applied on the {} route",
                        decision.route.label()
                    );
                }
            }
            let cwd = program.parent().map(|p| p.to_path_buf());
            let cmd = match decision.route {
                Route::WineOrProton => {
                    let (kind, arch) = match &sniffed {
                        Sniffed::Pe { arch } => {
                            (crabby_compat::detection::BinaryKind::PeExecutable, *arch)
                        }
                        Sniffed::MsiInstaller => {
                            (crabby_compat::detection::BinaryKind::MsiInstaller, None)
                        }
                        _ => (crabby_compat::detection::BinaryKind::BatchScript, None),
                    };
                    let mut req = LaunchRequest::new(program.clone(), kind, prefix);
                    req.program_arch = arch;
                    req.args = prog_args;
                    if let Some(store_path) = &profile_store {
                        if let Err(e) = apply_profile_store_flag(store_path, &program, &mut req) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                    }
                    match build_launch_plan(&req, &installs, None) {
                        Ok(plan) => plan_wine_launch(&plan, timeout, true),
                        Err(e) => {
                            eprintln!("cannot plan launch: {e}");
                            return ExitCode::from(1);
                        }
                    }
                }
                Route::Native => plan_native_launch(program.clone(), &prog_args, cwd, timeout),
                Route::QemuUser => {
                    let arch = match &sniffed {
                        Sniffed::Elf { arch, .. } => *arch,
                        _ => unreachable!("qemu-user route only for ELF"),
                    };
                    match tools.qemu_user_for(arch) {
                        Some(tool) => {
                            plan_qemu_user_launch(tool, program.clone(), &prog_args, timeout)
                        }
                        None => {
                            eprintln!("unavailable: qemu user-mode binary vanished");
                            return ExitCode::from(1);
                        }
                    }
                }
                Route::SeamlessVm => {
                    println!(
                        "use `crabby-compat vm-run` with a prepared disk image for this route"
                    );
                    return ExitCode::from(1);
                }
                Route::Unavailable | Route::Reject => {
                    eprintln!("not running: route is {}", decision.route.label());
                    return ExitCode::from(1);
                }
            };
            let cmd = match cmd {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            match execute(&cmd, mode.unwrap_or(ExecMode::DryRun)) {
                Ok(outcome) => {
                    print_outcome(&outcome);
                    outcome_exit_code(&outcome)
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("vm-run") => {
            let Some((
                guest,
                guest_seen,
                folders,
                firmware,
                tpm_socket,
                fw_seen,
                vfio_devices,
                vfio_primary,
                looking_glass,
                spice_socket,
                guest_agent_socket,
                qmp_socket,
                rest,
            )) = parse_vm_share_options(&args[1..])
            else {
                return usage();
            };
            let args: Vec<String> = std::iter::once(args[0].clone()).chain(rest).collect();
            let mut name: Option<String> = None;
            let mut mode: Option<ExecMode> = None;
            let mut disk: Option<PathBuf> = None;
            let mut timeout: Option<Duration> = None;
            let mut registry_file: Option<PathBuf> = None;
            let mut tpm_state_dir: Option<PathBuf> = None;
            let mut swtpm_binary: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--execute" | "--dry-run" => {
                        if mode.is_some() {
                            eprintln!("--execute/--dry-run given twice");
                            return usage();
                        }
                        mode = Some(if args[i] == "--execute" {
                            ExecMode::Execute
                        } else {
                            ExecMode::DryRun
                        });
                    }
                    "--disk" => {
                        if disk.is_some() {
                            eprintln!("--disk given twice");
                            return usage();
                        }
                        i += 1;
                        match args.get(i).filter(|v| !v.starts_with("--")) {
                            Some(p) => disk = Some(PathBuf::from(p)),
                            None => return usage(),
                        }
                    }
                    "--registry" => {
                        if registry_file.is_some() {
                            eprintln!("--registry given twice");
                            return usage();
                        }
                        i += 1;
                        match args.get(i).filter(|v| !v.starts_with("--")) {
                            Some(p) => registry_file = Some(PathBuf::from(p)),
                            None => return usage(),
                        }
                    }
                    "--tpm-state-dir" | "--swtpm" => {
                        let slot = if args[i] == "--tpm-state-dir" {
                            &mut tpm_state_dir
                        } else {
                            &mut swtpm_binary
                        };
                        if slot.is_some() {
                            eprintln!("{} given twice", args[i]);
                            return usage();
                        }
                        i += 1;
                        match args
                            .get(i)
                            .filter(|v| !v.starts_with("--") && !v.is_empty())
                        {
                            Some(v) => *slot = Some(PathBuf::from(v)),
                            None => return usage(),
                        }
                    }
                    "--timeout-secs" => {
                        if timeout.is_some() {
                            eprintln!("--timeout-secs given twice");
                            return usage();
                        }
                        i += 1;
                        match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                            Some(n) => timeout = Some(Duration::from_secs(n)),
                            None => return usage(),
                        }
                    }
                    other if !other.starts_with("--") => {
                        if name.is_some() {
                            eprintln!("vm-run takes one VM name");
                            return usage();
                        }
                        name = Some(other.to_string());
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            let mode = mode.unwrap_or(ExecMode::DryRun);
            // With --registry the saved spec runs as-is (parity
            // with vm-plan --registry): a name is required and
            // guest/share/disk overrides are refused rather
            // than silently diverging from the stored spec.
            let (spec, disk) = if let Some(file) = &registry_file {
                if guest_seen
                    || !folders.is_empty()
                    || fw_seen
                    || disk.is_some()
                    || !vfio_devices.is_empty()
                    || vfio_primary.is_some()
                    || looking_glass.is_some()
                    || spice_socket.is_some()
                    || guest_agent_socket.is_some()
                    || qmp_socket.is_some()
                {
                    eprintln!(
                    "--registry runs the saved spec as-is: no \
                    --guest/--share-virtiofs/--firmware-*/--tpm-socket/--disk/--qmp-socket/--guest-agent-socket/--spice-socket/--looking-glass/--vfio-* overrides"
                    );
                    return usage();
                }
                let Some(name) = &name else {
                    eprintln!("--registry needs a VM name");
                    return usage();
                };
                match load_vm_registry_file(file) {
                    Ok((registry, skipped, _)) => {
                        if skipped > 0 {
                            eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                        }
                        match registry.get(name) {
                            Some(spec) => (spec.clone(), spec.disk_path.clone()),
                            None => {
                                eprintln!("refused: no VM named {name:?} in {}", file.display());
                                return ExitCode::from(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                let name = name.unwrap_or_else(|| "windows-apps".to_string());
                let disk = disk.unwrap_or_else(|| {
                    roots
                        .home
                        .join(format!(".local/share/crabby/vm/{name}.qcow2"))
                });
                let disk = if disk.is_absolute() {
                    disk
                } else {
                    std::env::current_dir().unwrap_or_default().join(disk)
                };
                let mut spec = SeamlessVmSpec::windows_default(&name, disk.clone());
                spec.guest = guest;
                spec.shared_folders = folders;
                spec.vfio_devices = vfio_devices;
                spec.vfio_primary_gpu = vfio_primary;
                spec.looking_glass = looking_glass;
                spec.spice_socket = spice_socket;
                spec.guest_agent_socket = guest_agent_socket;
                spec.qmp_socket = qmp_socket;
                spec.firmware = firmware;
                spec.tpm_socket = tpm_socket;
                (spec, disk)
            };
            // TPM execute wiring: the supervisor needs an
            // explicit per-VM state dir (TPM key material);
            // without one we still refuse rather than start
            // QEMU with a dead TPM. The state dir is a runtime
            // input, not a spec override, so it is allowed
            // alongside --registry.
            if spec.tpm_socket.is_none() && (tpm_state_dir.is_some() || swtpm_binary.is_some()) {
                eprintln!("--tpm-state-dir/--swtpm need a TPM spec (--tpm-socket)");
                return usage();
            }
            if mode == ExecMode::Execute && spec.tpm_socket.is_some() && tpm_state_dir.is_none() {
                eprintln!(
                    "refused: TPM spec needs --tpm-state-dir DIR so the guarded \
                     swtpm supervisor can serve its socket; not starting QEMU \
                     with a dead TPM"
                );
                return ExitCode::from(1);
            }
            if mode == ExecMode::Execute {
                if let Some(fw) = &spec.firmware {
                    if !fw.code_path.is_file() || !fw.vars_path.is_file() {
                        eprintln!(
                            "refused: firmware code/vars must both exist before execute \
                             (copy the OVMF vars template to {} first)",
                            fw.vars_path.display()
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            if mode == ExecMode::Execute {
                // QEMU binds the QMP/SPICE sockets itself and may
                // unlink whatever already sits at those paths.
                // Refuse an occupied path before spawning anything,
                // matching the swtpm/guest-agent existing-socket
                // refusal; plan-time validation only warns.
                let problems = qemu_bound_socket_problems(&spec);
                if !problems.is_empty() {
                    for p in &problems {
                        eprintln!("refused: {p}");
                    }
                    return ExitCode::from(1);
                }
            }
            let host = HostCaps::probe(&roots.path_dirs);
            let Some(qemu) = detect_qemu(&roots.path_dirs) else {
                eprintln!("unavailable: qemu-system-* not found on PATH; not faking a VM launch");
                return ExitCode::from(1);
            };
            let iommu_groups = if spec.vfio_devices.is_empty() {
                Vec::new()
            } else {
                probe_iommu_groups(std::path::Path::new("/sys"))
            };
            if mode == ExecMode::Execute && !spec.vfio_devices.is_empty() {
                // QEMU cannot take a device still bound to its
                // host driver; refuse here naming the prepare
                // step instead of failing inside QEMU.
                let unprepared: Vec<String> =
                    spec.vfio_devices
                        .iter()
                        .filter(|addr| {
                            !iommu_groups.iter().flat_map(|g| &g.devices).any(|d| {
                                d.address == **addr && d.driver.as_deref() == Some("vfio-pci")
                            })
                        })
                        .map(|a| a.to_string())
                        .collect();
                if !unprepared.is_empty() {
                    eprintln!(
                        "refused: VFIO device(s) {} are not bound to vfio-pci; \
                         run `crabby-compat vfio prepare {} --state FILE --execute` first",
                        unprepared.join(", "),
                        unprepared.join(" ")
                    );
                    return ExitCode::from(1);
                }
            }
            let plan = match build_vm_plan_with_iommu(
                &spec,
                &host,
                &qemu.to_string_lossy(),
                &iommu_groups,
            ) {
                Ok(p) => p,
                Err(v) => {
                    for e in &v.errors {
                        eprintln!("error: {e}");
                    }
                    return ExitCode::from(1);
                }
            };
            for w in &plan.warnings {
                println!("  warning: {w}");
            }
            let cmd = match plan_vm_launch(&plan, disk, timeout) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            // virtiofs daemons must be listening before QEMU
            // connects; they spawn only on --execute and stop
            // (socket cleanup included) when this scope ends,
            // after QEMU exits. Dry-run spawns nothing.
            let mut daemons = DaemonSupervisor::default();
            if mode == ExecMode::Execute && !plan.daemons.is_empty() {
                let Some(binary) = detect_virtiofsd(&roots.path_dirs) else {
                    eprintln!(
                        "unavailable: virtiofsd not found on PATH or in libexec; \
                         not starting QEMU with dead virtiofs shares"
                    );
                    return ExitCode::from(1);
                };
                match DaemonSupervisor::spawn_all(&plan.daemons, &binary, Duration::from_secs(10)) {
                    Ok(sup) => {
                        println!("started {} virtiofsd daemon(s)", sup.len());
                        daemons = sup;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                for d in &plan.daemons {
                    println!("  daemon (dry run, not spawned): {d:?}");
                }
            }
            // swtpm must be listening on the TPM socket before
            // QEMU connects; spawn only on --execute, stop
            // (socket cleanup, state dir kept) after QEMU
            // exits. Dry-run prints the plan, spawns nothing.
            let mut tpm_supervisor: Option<SwtpmSupervisor> = None;
            if let (Some(socket), Some(state_dir)) = (&spec.tpm_socket, &tpm_state_dir) {
                let tpm_spec = match plan_swtpm(socket, state_dir) {
                    Ok(spec) => spec,
                    Err(e) => {
                        eprintln!("refused: {e}");
                        daemons.stop();
                        return ExitCode::from(1);
                    }
                };
                if mode == ExecMode::Execute {
                    let binary = match &swtpm_binary {
                        Some(path) => Some(path.clone()),
                        None => detect_swtpm(&roots.path_dirs),
                    };
                    let Some(binary) = binary else {
                        eprintln!(
                            "unavailable: swtpm not found on PATH; \
                             not starting QEMU with a dead TPM"
                        );
                        daemons.stop();
                        return ExitCode::from(1);
                    };
                    match SwtpmSupervisor::spawn(&tpm_spec, &binary, Duration::from_secs(10)) {
                        Ok(supervisor) => {
                            println!(
                                "started swtpm serving {} (state {})",
                                socket.display(),
                                state_dir.display()
                            );
                            tpm_supervisor = Some(supervisor);
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            daemons.stop();
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    println!(
                        "  swtpm (dry run, not spawned): {}",
                        tpm_spec.argv().join(" ")
                    );
                }
            }
            let outcome = execute(&cmd, mode);
            if let Some(supervisor) = &mut tpm_supervisor {
                supervisor.stop();
            }
            daemons.stop();
            match outcome {
                Ok(outcome) => {
                    print_outcome(&outcome);
                    outcome_exit_code(&outcome)
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("learn") => learn_cmd(&args, &roots),
        Some("classify") => {
            // Usage is `classify <exit-code|none> <stderr text...>`:
            // a missing or non-numeric code must not silently
            // classify as if no exit code was given.
            let Some(code_arg) = args.get(1) else {
                return usage();
            };
            let code: Option<i32> = if code_arg == "none" {
                None
            } else {
                match code_arg.parse::<i32>() {
                    Ok(c) => Some(c),
                    Err(_) => return usage(),
                }
            };
            let text = args[2.min(args.len())..].join(" ");
            if text.trim().is_empty() {
                return usage();
            }
            println!("{}", classify_failure(code, &text).label());
            ExitCode::SUCCESS
        }
        Some("guest-agent") if args.get(1).map(String::as_str) == Some("client") => {
            // Guest-side client: handshake + scripted messages
            // over an existing Unix socket. Dry run by default
            // (validates the script assuming the host grants
            // every offered cap; the real ack may narrow them,
            // and outbound is re-validated against the granted
            // set at execute time). Nothing connects without
            // --execute, and the socket is never created.
            let Some(socket) = args.get(2) else {
                return usage();
            };
            if socket.starts_with("--") {
                return usage();
            }
            let mut execute = false;
            let mut agent_name = "crabby-guest-agent".to_string();
            let mut offered = caps::KNOWN;
            let mut caps_given = false;
            let mut send_file: Option<PathBuf> = None;
            let mut file_inbox: Option<PathBuf> = None;
            let mut file_max_bytes: Option<u64> = None;
            let mut script: Vec<AgentMessage> = Vec::new();
            let mut wait_secs: u64 = 0;
            let mut timeout_secs: u64 = 5;
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 3;
            while i < args.len() {
                let flag = args[i].as_str();
                let value = |i: &mut usize| -> Option<String> {
                    *i += 1;
                    args.get(*i).filter(|v| !v.starts_with("--")).cloned()
                };
                match flag {
                    "--execute" => {
                        if execute {
                            eprintln!("--execute given twice");
                            return usage();
                        }
                        execute = true;
                    }
                    "--agent" | "--caps" | "--wait-secs" | "--timeout-secs" | "--send-file"
                    | "--file-inbox" | "--file-max-mib" => {
                        if seen.contains(&flag) {
                            eprintln!("{flag} given twice");
                            return usage();
                        }
                        seen.push(flag);
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        match flag {
                            "--agent" => agent_name = v,
                            "--caps" => {
                                caps_given = true;
                                match parse_caps_list(&v) {
                                    Some(bits) => offered = bits,
                                    None => return usage(),
                                }
                            }
                            "--send-file" => send_file = Some(PathBuf::from(v)),
                            "--file-inbox" => file_inbox = Some(PathBuf::from(v)),
                            "--file-max-mib" => match parse_file_max_mib(&v) {
                                Some(n) => file_max_bytes = Some(n),
                                None => return usage(),
                            },
                            "--wait-secs" => {
                                let Ok(n) = v.parse() else { return usage() };
                                wait_secs = n;
                            }
                            _ => {
                                let Ok(n) = v.parse::<u64>() else {
                                    return usage();
                                };
                                if n == 0 || n > 3600 {
                                    return usage();
                                }
                                timeout_secs = n;
                            }
                        }
                    }
                    "--window" => {
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        let Some((id, title)) = v.split_once(':') else {
                            return usage();
                        };
                        let Ok(id) = id.parse() else { return usage() };
                        script.push(AgentMessage::WindowOpened {
                            id,
                            title: title.to_string(),
                        });
                    }
                    "--focus-clear" => {
                        script.push(AgentMessage::WindowFocusCleared);
                    }
                    "--focus" | "--close" | "--heartbeat" => {
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        if flag == "--heartbeat" {
                            let Ok(seq) = v.parse() else { return usage() };
                            script.push(AgentMessage::Heartbeat { seq });
                        } else {
                            let Ok(id) = v.parse() else { return usage() };
                            script.push(if flag == "--focus" {
                                AgentMessage::WindowFocused { id }
                            } else {
                                AgentMessage::WindowClosed { id }
                            });
                        }
                    }
                    "--clipboard-text" => {
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        script.push(AgentMessage::Clipboard {
                            guest_to_host: true,
                            format: ClipboardFormat::Text,
                            data: v.into_bytes(),
                        });
                    }
                    "--drag" => {
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        script.push(AgentMessage::DragDropOffer {
                            guest_to_host: true,
                            names: v.split(',').map(str::to_string).collect(),
                        });
                    }
                    "--shutdown" => {
                        let Some(v) = value(&mut i) else {
                            return usage();
                        };
                        script.push(AgentMessage::Shutdown { reason: v });
                    }
                    _ => return usage(),
                }
                i += 1;
            }
            if wait_secs > 3600 {
                return usage();
            }
            if file_max_bytes.is_some() && send_file.is_none() && file_inbox.is_none() {
                eprintln!("--file-max-mib needs --send-file and/or --file-inbox");
                return usage();
            }
            if (send_file.is_some() || file_inbox.is_some())
                && caps_given
                && offered & caps::FILE_TRANSFER == 0
            {
                eprintln!("--send-file/--file-inbox need the file cap in --caps");
                return usage();
            }
            let file_options = ClientFileOptions {
                send_file,
                inbox: file_inbox,
                max_file_bytes: file_max_bytes.unwrap_or(MAX_FILE_BYTES),
            };
            if !execute {
                // Dry run: validate hello + script under the
                // assumption the host grants all offered caps
                // with an unbounded clipboard ceiling. The real
                // ack can only narrow this; execute re-validates.
                let mut session = ClientSession::new(offered);
                let hello = match session.hello(&agent_name) {
                    Ok(hello) => hello,
                    Err(e) => {
                        eprintln!("refused: {e}");
                        return ExitCode::from(1);
                    }
                };
                let assumed_ack = AgentMessage::HelloAck {
                    version: crabby_compat::guest_agent::PROTOCOL_VERSION,
                    caps: offered,
                    clipboard_max_bytes: u32::MAX,
                };
                if let Err(e) = session.accept_ack(&assumed_ack) {
                    eprintln!("refused: {e}");
                    return ExitCode::from(1);
                }
                println!("dry run: would connect to {socket} (nothing connected)");
                println!("  -> {}", hello.describe());
                for msg in &script {
                    if let Err(e) = session.check_outbound(msg) {
                        eprintln!("refused: {}: {e}", msg.describe());
                        return ExitCode::from(1);
                    }
                    println!("  -> {}", msg.describe());
                }
                if let Some(send) = &file_options.send_file {
                    println!(
                        "  -> file offer: {} (cap {} bytes; sent only after host accept)",
                        send.display(),
                        file_options.max_file_bytes
                    );
                }
                if let Some(inbox) = &file_options.inbox {
                    println!(
                        "  <- file inbox: {} (host offers accepted up to {} bytes, never overwriting)",
                        inbox.display(),
                        file_options.max_file_bytes
                    );
                }
                println!(
                    "ok: {} scripted message(s); host ack may narrow caps 0x{offered:08x} and the clipboard ceiling",
                    script.len()
                );
                return ExitCode::SUCCESS;
            }
            match run_client_with_files(
                std::path::Path::new(socket),
                &agent_name,
                offered,
                &script,
                Duration::from_secs(timeout_secs),
                Duration::from_secs(wait_secs),
                &file_options,
            ) {
                Ok(report) => {
                    println!(
                        "connected: negotiated caps 0x{:08x}, clipboard ceiling {} bytes",
                        report.negotiated_caps, report.clipboard_max_bytes
                    );
                    for sent in &report.sent {
                        println!("  -> {sent}");
                    }
                    for received in &report.received {
                        println!("  <- {received}");
                    }
                    for name in &report.files_sent {
                        println!("file sent: {name}");
                    }
                    for name in &report.files_received {
                        println!("file received: {name}");
                    }
                    for (name, offset) in &report.files_sent_resumed_from {
                        println!("file sent resumed from byte {offset}: {name}");
                    }
                    for (name, retained, size) in &report.files_retained_for_resume {
                        println!(
                            "file retained for resume, not stored: {name} ({retained} of {size} bytes)"
                        );
                    }
                    if report.window_focus_requests_received > 0
                        || report.window_close_requests_received > 0
                    {
                        println!(
                            "window control received: {} focus, {} close request(s)",
                            report.window_focus_requests_received,
                            report.window_close_requests_received
                        );
                    }
                    println!(
                        "ok: {} sent, {} received, {} file(s) sent, {} file(s) received",
                        report.sent.len(),
                        report.received.len(),
                        report.files_sent.len(),
                        report.files_received.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("guest-agent") => {
            // Validate a captured guest-agent frame stream
            // against the protocol + default clipboard policy.
            // No socket is opened and nothing is spawned; this
            // is the host-side contract check only.
            if args.get(1).map(String::as_str) == Some("serve") {
                return guest_agent_serve(&args[2..]);
            }
            if args.get(1).map(String::as_str) == Some("status") {
                return guest_agent_status(&args[2..]);
            }
            if args.get(1).map(String::as_str) == Some("channel-plan") {
                // virtio-serial fragments connecting a guest
                // agent to the host socket; dry-run only.
                let mut req = VirtioSerialRequest::default();
                let mut seen: Vec<&str> = Vec::new();
                let mut i = 2;
                while i < args.len() {
                    let flag = args[i].as_str();
                    if seen.contains(&flag) {
                        eprintln!("repeated flag {flag}");
                        return usage();
                    }
                    seen.push(flag);
                    let value = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
                    match flag {
                        "--guest" => {
                            match value.as_deref() {
                                Some("windows") => req.guest = GuestOs::Windows,
                                Some("linux") => req.guest = GuestOs::Linux,
                                _ => return usage(),
                            }
                            i += 1;
                        }
                        "--socket" => {
                            let Some(p) = value else { return usage() };
                            req.socket_path = PathBuf::from(p);
                            i += 1;
                        }
                        other => {
                            eprintln!("unknown flag {other}");
                            return usage();
                        }
                    }
                    i += 1;
                }
                return match plan_virtio_serial(&req) {
                    Ok(plan) => {
                        for fragment in &plan.qemu_fragments {
                            println!("qemu: {fragment}");
                        }
                        for step in &plan.steps {
                            println!("  step: {step}");
                        }
                        for warning in &plan.warnings {
                            println!("  warning: {warning}");
                        }
                        println!("dry run: nothing was spawned or bound");
                        ExitCode::SUCCESS
                    }
                    Err(errors) => {
                        for e in &errors {
                            eprintln!("refused: {e}");
                        }
                        ExitCode::from(1)
                    }
                };
            }
            if args.get(1).map(String::as_str) != Some("check") || args.len() != 3 {
                return usage();
            }
            let path = PathBuf::from(&args[2]);
            let bytes = match read_capped(&path, 16 * 1024 * 1024) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    eprintln!("refused: capture over the 16 MiB check cap");
                    return ExitCode::from(1);
                }
                Err(e) => {
                    eprintln!("cannot read {}: {e}", path.display());
                    return ExitCode::from(1);
                }
            };
            let messages = match decode_stream(&bytes) {
                Ok(messages) => messages,
                Err(e) => {
                    eprintln!("refused: {e}");
                    return ExitCode::from(1);
                }
            };
            let policy = ClipboardPolicy::from_spec(&SeamlessVmSpec::windows_default(
                "check",
                PathBuf::from("check.qcow2"),
            ));
            let mut session = AgentSession::new();
            for (i, msg) in messages.iter().enumerate() {
                match session.accept(
                    msg,
                    &policy,
                    &crabby_compat::guest_agent::FileTransferPolicy::permissive(),
                ) {
                    Ok(ack) => {
                        println!("{i}: {}", msg.describe());
                        if let Some(ack) = ack {
                            println!("   -> {}", ack.describe());
                        }
                    }
                    Err(e) => {
                        eprintln!("refused at frame {i} ({}): {e}", msg.describe());
                        return ExitCode::from(1);
                    }
                }
            }
            println!(
                "ok: {} frame(s), session {:?}, {} window(s) open",
                messages.len(),
                session.state(),
                session.open_windows()
            );
            ExitCode::SUCCESS
        }

        Some("assoc")
            if matches!(
                args.get(1).map(String::as_str),
                Some("status" | "install" | "uninstall")
            ) =>
        {
            // Association management against an explicit config
            // dir (never an implicit real home): status is
            // read-only; install/uninstall are dry-run plans
            // unless --execute is given.
            let action = args[1].as_str();
            let mut config_dir: Option<PathBuf> = None;
            let mut exec_path: Option<PathBuf> = None;
            let mut execute = false;
            let mut seen: Vec<&str> = Vec::new();
            let rest = &args[2..];
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                if seen.contains(&flag) {
                    return usage();
                }
                seen.push(flag);
                match flag {
                    "--config-dir" => {
                        i += 1;
                        match rest.get(i) {
                            Some(p) if !p.starts_with("--") => config_dir = Some(PathBuf::from(p)),
                            _ => return usage(),
                        }
                    }
                    "--exec" if action == "install" => {
                        i += 1;
                        match rest.get(i) {
                            Some(p) if !p.starts_with("--") => exec_path = Some(PathBuf::from(p)),
                            _ => return usage(),
                        }
                    }
                    "--execute" if action != "status" => execute = true,
                    _ => return usage(),
                }
                i += 1;
            }
            let Some(config_dir) = config_dir else {
                return usage();
            };
            if !config_dir.is_absolute() {
                eprintln!("--config-dir must be an absolute path");
                return ExitCode::from(1);
            }
            match action {
                "status" => {
                    let status = association_status(&config_dir);
                    println!("config dir: {}", config_dir.display());
                    println!(
                        "desktop entry: {}",
                        if status.desktop_is_ours {
                            "present (Crabby's)"
                        } else if status.desktop_present {
                            "present (not Crabby's)"
                        } else {
                            "absent"
                        }
                    );
                    if let Some(exec) = &status.exec_line {
                        println!("exec: {exec}");
                    }
                    for (mime, default) in &status.defaults {
                        println!("default {mime}: {}", default.as_deref().unwrap_or("(none)"));
                    }
                    println!(
                        "installed: {}",
                        if status.installed() { "yes" } else { "no" }
                    );
                    ExitCode::SUCCESS
                }
                "install" => {
                    let exec_path = match exec_path {
                        Some(p) => p,
                        None => match std::env::current_exe() {
                            Ok(p) => p,
                            Err(e) => {
                                eprintln!("cannot resolve this binary's path: {e}");
                                return ExitCode::from(1);
                            }
                        },
                    };
                    if !execute {
                        println!(
                            "would write {}/applications/crabby-compat.desktop (Exec={} open %f)",
                            config_dir.display(),
                            exec_path.display()
                        );
                        println!(
                            "would patch {}/mimeapps.list defaults (dry run; pass --execute)",
                            config_dir.display()
                        );
                        return ExitCode::SUCCESS;
                    }
                    match install_association(&config_dir, &exec_path) {
                        Ok(written) => {
                            for path in written {
                                println!("wrote {}", path.display());
                            }
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("install refused: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                _ => {
                    if !execute {
                        let status = association_status(&config_dir);
                        println!(
                            "would remove Crabby's desktop entry and mimeapps defaults under {} (installed: {}; dry run; pass --execute)",
                            config_dir.display(),
                            if status.installed() { "yes" } else { "no" }
                        );
                        return ExitCode::SUCCESS;
                    }
                    match uninstall_association(&config_dir) {
                        Ok(changed) => {
                            if changed.is_empty() {
                                println!("nothing to remove");
                            }
                            for path in changed {
                                println!("updated/removed {}", path.display());
                            }
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("uninstall refused: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
            }
        }
        Some("open") | Some("assoc") => {
            // `open <file>` is the .desktop Exec target; `assoc
            // decide <file>` is the same decision spelled out and
            // stays decision-only. `open` is a dry-run plan unless
            // --execute is given, and only a Launch decision may
            // execute: AskUser/SeamlessVm/Reject never launch.
            let (file, rest) = if args[0] == "assoc" {
                if args.get(1).map(String::as_str) != Some("decide") {
                    return usage();
                }
                (args.get(2), &args[3.min(args.len())..])
            } else {
                (args.get(1), &args[2.min(args.len())..])
            };
            let Some(file) = file else { return usage() };
            let mut mode = ExecMode::DryRun;
            let mut prefix = roots.home.join(".local/share/crabby/compat/default");
            let mut timeout: Option<Duration> = None;
            let mut profile_store: Option<PathBuf> = None;
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                if args[0] == "assoc" || seen.contains(&flag) {
                    return usage();
                }
                seen.push(flag);
                match flag {
                    "--execute" => mode = ExecMode::Execute,
                    "--prefix" => {
                        i += 1;
                        match rest.get(i) {
                            Some(p) if !p.starts_with("--") => prefix = PathBuf::from(p),
                            _ => return usage(),
                        }
                    }
                    "--timeout-secs" => {
                        i += 1;
                        match rest.get(i).and_then(|v| v.parse::<u64>().ok()) {
                            Some(n) if n > 0 => timeout = Some(Duration::from_secs(n)),
                            _ => return usage(),
                        }
                    }
                    "--profile-store" => {
                        i += 1;
                        match rest.get(i) {
                            Some(p) if !p.starts_with("--") => {
                                profile_store = Some(PathBuf::from(p))
                            }
                            _ => return usage(),
                        }
                    }
                    _ => return usage(),
                }
                i += 1;
            }
            let path = PathBuf::from(file);
            // Sniff at most 64KiB; never read a whole (possibly
            // multi-GB) installer just to classify it.
            // Non-blocking regular-file head read: a fifo or
            // device at the installer path must refuse, not
            // block the open forever (read_head_bytes is the
            // guarded helper; symlinks to a regular installer
            // still follow, as before).
            let head = read_head_bytes(&path, 65536);
            let head = &head[..];
            match decide_open(&path, head, &AssociationTable::new(), None) {
                OpenDecision::Launch {
                    kind,
                    arch,
                    reasons,
                    ..
                } => {
                    println!(
                        "{}: {kind:?}{}",
                        path.display(),
                        arch.map(|a| format!(", {}", a.label())).unwrap_or_default()
                    );
                    for r in &reasons {
                        println!("  {r}");
                    }
                    let mut req = LaunchRequest::new(path.clone(), kind, prefix);
                    req.program_arch = arch;
                    if let Some(store_path) = &profile_store {
                        if let Err(e) = apply_profile_store_flag(store_path, &path, &mut req) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                    }
                    let installs = detect_runtimes(&roots);
                    match build_launch_plan(&req, &installs, None) {
                        Ok(plan) => {
                            println!("runtime: {} ({})", plan.runtime_name, plan.runtime_id);
                            for w in &plan.warnings {
                                println!("  warning: {w}");
                            }
                            if mode == ExecMode::DryRun {
                                println!("argv (dry run, not executed): {:?}", plan.argv);
                                return ExitCode::SUCCESS;
                            }
                            // Same guarded path as `run`: the plan
                            // is re-validated at spawn by execute().
                            match plan_wine_launch(&plan, timeout, true)
                                .and_then(|cmd| execute(&cmd, mode))
                            {
                                Ok(outcome) => {
                                    print_outcome(&outcome);
                                    outcome_exit_code(&outcome)
                                }
                                Err(e) => {
                                    eprintln!("{e}");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("cannot plan launch: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                OpenDecision::AskUser { reason } => {
                    println!("ask user: {reason}");
                    if mode == ExecMode::Execute {
                        eprintln!("not launching: decision needs the user first");
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                OpenDecision::SeamlessVm { reason } => {
                    println!("seamless VM: {reason}");
                    if mode == ExecMode::Execute {
                        eprintln!(
                            "not launching: use `crabby-compat vm-run` with a prepared disk image for this route"
                        );
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                OpenDecision::Reject { reason } => {
                    eprintln!("not opening: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        Some("prefix") => {
            match args.get(1).map(String::as_str) {
                Some("plan-create") => {
                    let (Some(base), Some(name)) = (args.get(2), args.get(3)) else {
                        return usage();
                    };
                    let mut kind = PrefixKind::Wine;
                    let mut arch = PrefixArch::Win64;
                    let mut seen: Vec<&str> = Vec::new();
                    for flag in &args[4..] {
                        if seen.contains(&flag.as_str()) {
                            eprintln!("{flag} given twice");
                            return usage();
                        }
                        seen.push(flag.as_str());
                        match flag.as_str() {
                            "--proton" => kind = PrefixKind::ProtonCompatData,
                            "--win32" => arch = PrefixArch::Win32,
                            _ => return usage(),
                        }
                    }
                    return print_prefix_plan(plan_create_prefix(
                        &PathBuf::from(base),
                        name,
                        kind,
                        arch,
                        None,
                    ));
                }
                Some("create") => {
                    let (Some(base), Some(name)) = (args.get(2), args.get(3)) else {
                        return usage();
                    };
                    let mut kind = PrefixKind::Wine;
                    let mut arch = PrefixArch::Win64;
                    let mut execute = false;
                    let mut timeout_secs: u64 = 300;
                    let mut seen: Vec<&str> = Vec::new();
                    let mut i = 4;
                    while i < args.len() {
                        let flag = args[i].as_str();
                        if seen.contains(&flag) {
                            return usage();
                        }
                        seen.push(flag);
                        match flag {
                            "--proton" => kind = PrefixKind::ProtonCompatData,
                            "--win32" => arch = PrefixArch::Win32,
                            "--execute" => execute = true,
                            "--timeout-secs" => {
                                let Some(v) = args.get(i + 1) else {
                                    return usage();
                                };
                                if v.starts_with("--") {
                                    return usage();
                                }
                                let Ok(n) = v.parse::<u64>() else {
                                    return usage();
                                };
                                if n == 0 || n > 24 * 3600 {
                                    return usage();
                                }
                                timeout_secs = n;
                                i += 1;
                            }
                            _ => return usage(),
                        }
                        i += 1;
                    }
                    let base = PathBuf::from(base);
                    if !execute {
                        let code =
                            print_prefix_plan(plan_create_prefix(&base, name, kind, arch, None));
                        if code == ExitCode::SUCCESS {
                            println!("nothing created; re-run with --execute to create");
                        }
                        return code;
                    }
                    // Wine init needs a probed runtime; Proton
                    // compatdata creation spawns nothing.
                    let installs = detect_runtimes(&ProbeRoots::default());
                    let runtime = match kind {
                        PrefixKind::Wine => installs.iter().find(|r| !r.kind.is_proton()),
                        PrefixKind::ProtonCompatData => None,
                    };
                    return match execute_create_prefix(
                        &base,
                        name,
                        kind,
                        arch,
                        runtime,
                        Duration::from_secs(timeout_secs),
                    ) {
                        Ok(r) => {
                            println!("created: {}", r.path.display());
                            println!("kind: {}", r.kind.label());
                            println!("initialized: {}", r.initialized);
                            println!("health: {}", r.health);
                            if let Some(outcome) = &r.outcome {
                                println!("init: {outcome}");
                            }
                            for w in &r.warnings {
                                println!("warning: {w}");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(errs) => {
                            for e in errs {
                                eprintln!("refused: {e}");
                            }
                            ExitCode::from(1)
                        }
                    };
                }
                Some("plan-delete") => {
                    let Some(dir) = args.get(2) else {
                        return usage();
                    };
                    if args.len() > 3 {
                        return usage();
                    }
                    let path = PathBuf::from(dir);
                    // Kind/arch come from inspection when known;
                    // the plan's refusals do not depend on them.
                    let got = inspect_prefix(&path);
                    let entry = ManagedPrefix {
                        id: "cli".into(),
                        name: "cli".into(),
                        path,
                        kind: got.kind.unwrap_or(PrefixKind::Wine),
                        arch: got.arch.unwrap_or(PrefixArch::Win64),
                        runtime_id: None,
                        created_unix: 0,
                        last_used_unix: None,
                    };
                    return print_prefix_plan(plan_delete_prefix(&entry));
                }
                Some("delete") => {
                    let Some(dir) = args.get(2) else {
                        return usage();
                    };
                    let mut confirm: Option<String> = None;
                    let mut registry_file: Option<PathBuf> = None;
                    let mut rest = args[3..].iter();
                    while let Some(flag) = rest.next() {
                        let Some(value) = rest.next() else {
                            return usage();
                        };
                        match flag.as_str() {
                            "--confirm" if confirm.is_none() => {
                                confirm = Some(value.clone());
                            }
                            "--registry" if registry_file.is_none() => {
                                registry_file = Some(PathBuf::from(value));
                            }
                            _ => return usage(),
                        }
                    }
                    let path = PathBuf::from(dir);
                    // Resolve the registry entry before anything is
                    // deleted: afterwards the path no longer
                    // canonicalizes, and a corrupt registry must
                    // refuse up front rather than be rewritten
                    // (dropping its corrupt lines) after the tree
                    // is already gone.
                    let mut registry_state = None;
                    if let Some(file) = &registry_file {
                        match load_registry_file(file) {
                            Ok((registry, 0, _)) => {
                                let registered_id =
                                    registry.get_by_path(&path).map(|p| p.id.clone());
                                registry_state = Some((registry, registered_id));
                            }
                            Ok((_, skipped, _)) => {
                                eprintln!(
                                    "refused: registry {} has {skipped} corrupt line(s); \
                                     fix it before deleting so the rewrite cannot drop them; \
                                     nothing deleted",
                                    file.display()
                                );
                                return ExitCode::from(1);
                            }
                            Err(e) => {
                                eprintln!(
                                    "refused: cannot load registry {}: {e}; nothing deleted",
                                    file.display()
                                );
                                return ExitCode::from(1);
                            }
                        }
                    }
                    let got = inspect_prefix(&path);
                    let entry = ManagedPrefix {
                        id: "cli".into(),
                        name: "cli".into(),
                        path,
                        kind: got.kind.unwrap_or(PrefixKind::Wine),
                        arch: got.arch.unwrap_or(PrefixArch::Win64),
                        runtime_id: None,
                        created_unix: 0,
                        last_used_unix: None,
                    };
                    let Some(confirm) = confirm else {
                        // No confirmation: show the plan, delete nothing.
                        let code = print_prefix_plan(plan_delete_prefix(&entry));
                        if code == ExitCode::SUCCESS {
                            if let (Some(file), Some((_, registered_id))) =
                                (&registry_file, &registry_state)
                            {
                                match registered_id {
                                    Some(id) => println!(
                                        "registry: entry {id} in {} will be removed after deletion",
                                        file.display()
                                    ),
                                    None => println!(
                                        "registry: no entry for this path in {}",
                                        file.display()
                                    ),
                                }
                            }
                            let name = entry
                                .path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            println!("nothing deleted; re-run with --confirm {name} to delete");
                        }
                        return code;
                    };
                    return match execute_delete_prefix(&entry, &confirm) {
                        Ok(r) => {
                            println!(
                                "deleted {}: {} files, {} dirs, {} symlinks, {} bytes",
                                r.path.display(),
                                r.files_removed,
                                r.dirs_removed,
                                r.symlinks_removed,
                                r.bytes_removed
                            );
                            if let (Some(file), Some((mut registry, Some(id)))) =
                                (&registry_file, registry_state)
                            {
                                registry.remove(&id);
                                if let Err(e) = save_registry_file(file, &registry) {
                                    eprintln!(
                                        "warning: prefix deleted but registry {} not updated \
                                         (entry {id} remains): {e}",
                                        file.display()
                                    );
                                    return ExitCode::from(1);
                                }
                                println!("registry: removed entry {id} from {}", file.display());
                            }
                            ExitCode::SUCCESS
                        }
                        Err(errs) => {
                            for e in errs {
                                eprintln!("refused: {e}");
                            }
                            ExitCode::from(1)
                        }
                    };
                }
                Some("drive") => {
                    let parse_letter = |s: &str| -> Option<char> {
                        let mut chars = s.chars();
                        match (chars.next(), chars.next(), chars.next()) {
                            (Some(c), None, None) if c.is_ascii_alphabetic() => {
                                Some(c.to_ascii_lowercase())
                            }
                            (Some(c), Some(':'), None) if c.is_ascii_alphabetic() => {
                                Some(c.to_ascii_lowercase())
                            }
                            _ => None,
                        }
                    };
                    match args.get(2).map(String::as_str) {
                        Some("list") => {
                            let Some(dir) = args.get(3) else {
                                return usage();
                            };
                            if args.len() > 4 {
                                return usage();
                            }
                            let got = inspect_prefix(&PathBuf::from(dir));
                            println!("health: {}", got.health.label());
                            for m in &got.drive_mappings {
                                println!(
                                    "drive {}: -> {}{}",
                                    m.letter,
                                    m.target.display(),
                                    if m.target_exists { "" } else { " (missing)" }
                                );
                            }
                            println!("{} drive mapping(s)", got.drive_mappings.len());
                            for w in &got.warnings {
                                println!("warning: {w}");
                            }
                            return if got.health == crabby_compat::prefix::PrefixHealth::Initialized
                            {
                                ExitCode::SUCCESS
                            } else {
                                ExitCode::from(1)
                            };
                        }
                        Some("add") => {
                            let (Some(dir), Some(letter_s), Some(target)) =
                                (args.get(3), args.get(4), args.get(5))
                            else {
                                return usage();
                            };
                            let Some(letter) = parse_letter(letter_s) else {
                                return usage();
                            };
                            let execute = match &args[6..] {
                                [] => false,
                                [f] if f == "--execute" => true,
                                _ => return usage(),
                            };
                            let prefix = PathBuf::from(dir);
                            let target = PathBuf::from(target);
                            if !execute {
                                let code = print_prefix_plan(plan_add_drive_mapping(
                                    &prefix, letter, &target,
                                ));
                                if code == ExitCode::SUCCESS {
                                    println!("nothing created; re-run with --execute to add");
                                }
                                return code;
                            }
                            return match execute_add_drive_mapping(&prefix, letter, &target) {
                                Ok(r) => {
                                    println!(
                                        "added drive {}: {} -> {}",
                                        r.letter,
                                        r.link.display(),
                                        r.target.display()
                                    );
                                    for w in &r.warnings {
                                        println!("warning: {w}");
                                    }
                                    ExitCode::SUCCESS
                                }
                                Err(errs) => {
                                    for e in errs {
                                        eprintln!("refused: {e}");
                                    }
                                    ExitCode::from(1)
                                }
                            };
                        }
                        Some("remove") => {
                            let (Some(dir), Some(letter_s)) = (args.get(3), args.get(4)) else {
                                return usage();
                            };
                            let Some(letter) = parse_letter(letter_s) else {
                                return usage();
                            };
                            let execute = match &args[5..] {
                                [] => false,
                                [f] if f == "--execute" => true,
                                _ => return usage(),
                            };
                            let prefix = PathBuf::from(dir);
                            if !execute {
                                let code =
                                    print_prefix_plan(plan_remove_drive_mapping(&prefix, letter));
                                if code == ExitCode::SUCCESS {
                                    println!("nothing removed; re-run with --execute to remove");
                                }
                                return code;
                            }
                            return match execute_remove_drive_mapping(&prefix, letter) {
                                Ok(r) => {
                                    println!(
                                        "removed drive {}: {} (was -> {}; target untouched)",
                                        r.letter,
                                        r.link.display(),
                                        r.target.display()
                                    );
                                    ExitCode::SUCCESS
                                }
                                Err(errs) => {
                                    for e in errs {
                                        eprintln!("refused: {e}");
                                    }
                                    ExitCode::from(1)
                                }
                            };
                        }
                        _ => {
                            // Managed form: `prefix drive <registry.txt>
                            // <id> list|add <letter> <abs-target>
                            // [--execute]|remove <letter> [--execute]`.
                            // Strict shape validation (rc2) happens
                            // before the registry file is read.
                            let (Some(registry_file), Some(id), Some(action)) =
                                (args.get(2), args.get(3), args.get(4).map(String::as_str))
                            else {
                                return usage();
                            };
                            if registry_file.is_empty()
                                || id.is_empty()
                                || registry_file.starts_with("--")
                                || id.starts_with("--")
                            {
                                return usage();
                            }
                            let mut letter: Option<char> = None;
                            let mut target: Option<PathBuf> = None;
                            let mut execute = false;
                            match action {
                                "list" => {
                                    if args.len() != 5 {
                                        return usage();
                                    }
                                }
                                "add" => {
                                    if args.len() != 7 && args.len() != 8 {
                                        return usage();
                                    }
                                    let Some(parsed) = parse_letter(&args[5]) else {
                                        return usage();
                                    };
                                    letter = Some(parsed);
                                    if args[6].starts_with("--") {
                                        return usage();
                                    }
                                    target = Some(PathBuf::from(&args[6]));
                                    execute = match &args[7..] {
                                        [] => false,
                                        [f] if f == "--execute" => true,
                                        _ => return usage(),
                                    };
                                }
                                "remove" => {
                                    if args.len() != 6 && args.len() != 7 {
                                        return usage();
                                    }
                                    let Some(parsed) = parse_letter(&args[5]) else {
                                        return usage();
                                    };
                                    letter = Some(parsed);
                                    execute = match &args[6..] {
                                        [] => false,
                                        [f] if f == "--execute" => true,
                                        _ => return usage(),
                                    };
                                }
                                _ => return usage(),
                            }
                            let file = PathBuf::from(registry_file);
                            let (registry, skipped, existed) = match load_registry_file(&file) {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    return ExitCode::from(1);
                                }
                            };
                            if skipped > 0 {
                                eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                            }
                            if !existed {
                                eprintln!(
                                    "refused: no registry file yet ({}); \
                                     register a prefix first (nothing created)",
                                    file.display()
                                );
                                return ExitCode::from(1);
                            }
                            let resolved = match resolve_managed_prefix(&registry, id) {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    return ExitCode::from(1);
                                }
                            };
                            match action {
                                "list" => {
                                    let got = inspect_prefix(&resolved.path);
                                    let rendered = render_managed_drive_list(&resolved, &got);
                                    print!("{rendered}");
                                    if !rendered.ends_with('\n') {
                                        println!();
                                    }
                                    return if got.health
                                        == crabby_compat::prefix::PrefixHealth::Initialized
                                    {
                                        ExitCode::SUCCESS
                                    } else {
                                        ExitCode::from(1)
                                    };
                                }
                                "add" => {
                                    let (Some(letter), Some(target)) = (letter, target) else {
                                        return usage();
                                    };
                                    println!(
                                        "prefix: {} ({})",
                                        resolved.id,
                                        resolved.path.display()
                                    );
                                    if !execute {
                                        let code = print_prefix_plan(plan_add_drive_mapping(
                                            &resolved.path,
                                            letter,
                                            &target,
                                        ));
                                        if code == ExitCode::SUCCESS {
                                            println!(
                                                "nothing created; re-run with --execute to add"
                                            );
                                        }
                                        return code;
                                    }
                                    return match execute_add_drive_mapping(
                                        &resolved.path,
                                        letter,
                                        &target,
                                    ) {
                                        Ok(r) => {
                                            println!(
                                                "added drive {}: {} -> {}",
                                                r.letter,
                                                r.link.display(),
                                                r.target.display()
                                            );
                                            for w in &r.warnings {
                                                println!("warning: {w}");
                                            }
                                            ExitCode::SUCCESS
                                        }
                                        Err(errs) => {
                                            for e in errs {
                                                eprintln!("refused: {e}");
                                            }
                                            ExitCode::from(1)
                                        }
                                    };
                                }
                                "remove" => {
                                    let Some(letter) = letter else {
                                        return usage();
                                    };
                                    println!(
                                        "prefix: {} ({})",
                                        resolved.id,
                                        resolved.path.display()
                                    );
                                    if !execute {
                                        let code = print_prefix_plan(plan_remove_drive_mapping(
                                            &resolved.path,
                                            letter,
                                        ));
                                        if code == ExitCode::SUCCESS {
                                            println!(
                                                "nothing removed; re-run with --execute to remove"
                                            );
                                        }
                                        return code;
                                    }
                                    return match execute_remove_drive_mapping(
                                        &resolved.path,
                                        letter,
                                    ) {
                                        Ok(r) => {
                                            println!(
                                                "removed drive {}: {} (was -> {}; target untouched)",
                                                r.letter,
                                                r.link.display(),
                                                r.target.display()
                                            );
                                            ExitCode::SUCCESS
                                        }
                                        Err(errs) => {
                                            for e in errs {
                                                eprintln!("refused: {e}");
                                            }
                                            ExitCode::from(1)
                                        }
                                    };
                                }
                                _ => return usage(),
                            }
                        }
                    }
                }
                Some("run") => {
                    // Managed-prefix launch: the registered entry
                    // supplies the prefix path, kind, and runtime
                    // choice; everything else mirrors the raw
                    // top-level `run` Wine/Proton path. Dry run
                    // unless --execute.
                    let (Some(registry_file), Some(id), Some(program_arg)) =
                        (args.get(2), args.get(3), args.get(4))
                    else {
                        return usage();
                    };
                    if registry_file.starts_with("--")
                        || id.starts_with("--")
                        || program_arg.starts_with("--")
                    {
                        return usage();
                    }
                    // Strict flag validation before the registry
                    // file or the program is read, so a repeated
                    // or conflicting flag is a usage error (rc2)
                    // even when those paths are also bad.
                    let mut mode: Option<ExecMode> = None;
                    let mut timeout: Option<Duration> = None;
                    let mut profile_store: Option<PathBuf> = None;
                    let mut prog_args: Vec<String> = Vec::new();
                    let mut i = 5;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--execute" | "--dry-run" => {
                                if mode.is_some() {
                                    eprintln!("--execute/--dry-run given twice");
                                    return usage();
                                }
                                mode = Some(if args[i] == "--execute" {
                                    ExecMode::Execute
                                } else {
                                    ExecMode::DryRun
                                });
                            }
                            "--profile-store" => {
                                if profile_store.is_some() {
                                    eprintln!("--profile-store given twice");
                                    return usage();
                                }
                                i += 1;
                                match args.get(i).filter(|v| !v.starts_with("--")) {
                                    Some(p) => profile_store = Some(PathBuf::from(p)),
                                    None => return usage(),
                                }
                            }
                            "--timeout-secs" => {
                                // Mirrors raw `run` exactly: a plain
                                // u64 parse, no zero refusal and no
                                // upper cap.
                                if timeout.is_some() {
                                    eprintln!("--timeout-secs given twice");
                                    return usage();
                                }
                                i += 1;
                                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                                    Some(n) => timeout = Some(Duration::from_secs(n)),
                                    None => return usage(),
                                }
                            }
                            "--" => {
                                prog_args.extend(args[i + 1..].iter().cloned());
                                break;
                            }
                            other => {
                                eprintln!("unknown flag {other}");
                                return usage();
                            }
                        }
                        i += 1;
                    }
                    let registry_path = PathBuf::from(registry_file);
                    let (registry, skipped, existed) = match load_registry_file(&registry_path) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    if skipped > 0 {
                        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                    }
                    if !existed {
                        eprintln!(
                            "refused: no registry file yet ({}); nothing run",
                            registry_path.display()
                        );
                        return ExitCode::from(1);
                    }
                    let prefix = match resolve_registered_prefix(registry.prefixes(), id) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    let program_input = PathBuf::from(program_arg);
                    println!("{}", render_header(&prefix, &program_input));
                    let inspection = inspect_prefix(&prefix.path);
                    let warnings = launch_warnings(&prefix, &inspection);
                    for w in inspection.warnings.iter().chain(warnings.iter()) {
                        println!("  warning: {w}");
                    }
                    let problems = launch_problems(&prefix, &inspection);
                    if !problems.is_empty() {
                        for p in &problems {
                            eprintln!("refused: {p}");
                        }
                        return ExitCode::from(1);
                    }
                    let program = match std::fs::canonicalize(&program_input) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("cannot read {}: {e}", program_input.display());
                            return ExitCode::from(1);
                        }
                    };
                    let sniffed = match sniff_file(&program) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("cannot sniff {}: {e}", program.display());
                            return ExitCode::from(1);
                        }
                    };
                    let installs = detect_runtimes(&roots);
                    let tools = probe_tools(&roots.path_dirs);
                    let decision =
                        decide_route(sniffed.clone(), &installs, &tools, host_elf_arch());
                    println!("{}: {}", program.display(), sniffed.label());
                    println!("route: {}", decision.route.label());
                    for r in &decision.reasons {
                        println!("  {r}");
                    }
                    match decision.route {
                        Route::WineOrProton => {}
                        Route::Native | Route::QemuUser | Route::SeamlessVm => {
                            // Prefix-scoped: a registered prefix
                            // must not silently launch native (or
                            // emulated/VM) code that ignores it.
                            eprintln!(
                                "refused: prefix run serves Wine/Proton programs only; \
                                 the {} route does not use a registered prefix — \
                                 use `crabby-compat run <program>` for this program",
                                decision.route.label()
                            );
                            return ExitCode::from(1);
                        }
                        Route::Unavailable | Route::Reject => {
                            eprintln!("not running: route is {}", decision.route.label());
                            return ExitCode::from(1);
                        }
                    }
                    let (kind, arch) = match &sniffed {
                        Sniffed::Pe { arch } => {
                            (crabby_compat::detection::BinaryKind::PeExecutable, *arch)
                        }
                        Sniffed::MsiInstaller => {
                            (crabby_compat::detection::BinaryKind::MsiInstaller, None)
                        }
                        _ => (crabby_compat::detection::BinaryKind::BatchScript, None),
                    };
                    let mut req = LaunchRequest::new(program.clone(), kind, prefix.path.clone());
                    req.program_arch = arch;
                    req.args = prog_args;
                    req.choice = runtime_choice_for(&prefix);
                    if let Some(store_path) = &profile_store {
                        let pinned = req.choice.clone();
                        if let Err(e) = apply_profile_store_flag(store_path, &program, &mut req) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                        if req.choice != pinned {
                            println!(
                                "  warning: profile runtime choice ignored; \
                                 the registered prefix kind/runtime wins"
                            );
                            req.choice = pinned;
                        }
                    }
                    let cmd = match build_launch_plan(&req, &installs, None) {
                        Ok(plan) => plan_wine_launch(&plan, timeout, true),
                        Err(e) => {
                            eprintln!("cannot plan launch: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    let cmd = match cmd {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                    };
                    return match execute(&cmd, mode.unwrap_or(ExecMode::DryRun)) {
                        Ok(outcome) => {
                            print_outcome(&outcome);
                            outcome_exit_code(&outcome)
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    };
                }
                Some("registry") => {
                    let (Some(sub), Some(file)) = (args.get(2).map(String::as_str), args.get(3))
                    else {
                        return usage();
                    };
                    let file = PathBuf::from(file);
                    let (mut registry, skipped, existed) = match load_registry_file(&file) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    if skipped > 0 {
                        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                    }
                    return match sub {
                        "list" => {
                            if args.len() > 4 {
                                return usage();
                            }
                            if !existed {
                                println!("no registry file yet ({}); 0 prefixes", file.display());
                                return ExitCode::SUCCESS;
                            }
                            for p in registry.prefixes() {
                                println!(
                                    "{}  {}  {}  {}  {}",
                                    p.id,
                                    p.name,
                                    p.kind.as_str(),
                                    p.arch.label(),
                                    p.path.display()
                                );
                            }
                            println!("{} prefix(es)", registry.prefixes().len());
                            ExitCode::SUCCESS
                        }
                        "orphans" => {
                            if args.len() > 4 {
                                return usage();
                            }
                            let orphans = registry.orphans();
                            for (p, health) in &orphans {
                                println!("{}  {}  {}", p.id, health.label(), p.path.display());
                            }
                            println!("{} orphan(s)", orphans.len());
                            ExitCode::SUCCESS
                        }
                        "add" => {
                            let Some(dir) = args.get(4) else {
                                return usage();
                            };
                            let dir = PathBuf::from(dir);
                            let mut name: Option<String> = None;
                            let mut runtime: Option<String> = None;
                            let mut i = 5;
                            while i < args.len() {
                                let slot = match args[i].as_str() {
                                    "--name" => &mut name,
                                    "--runtime" => &mut runtime,
                                    _ => return usage(),
                                };
                                if slot.is_some() {
                                    return usage();
                                }
                                match args.get(i + 1) {
                                    Some(v) if !v.starts_with("--") => *slot = Some(v.clone()),
                                    _ => return usage(),
                                }
                                i += 2;
                            }
                            let name = name.unwrap_or_else(|| {
                                dir.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| "prefix".into())
                            });
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs() as i64)
                                .unwrap_or(0);
                            match register_prefix_path(
                                &mut registry,
                                &dir,
                                &name,
                                runtime.as_deref(),
                                now,
                            ) {
                                Ok((id, warnings)) => {
                                    for w in &warnings {
                                        eprintln!("warning: {w}");
                                    }
                                    if let Err(e) = save_registry_file(&file, &registry) {
                                        eprintln!("refused: {e}");
                                        return ExitCode::from(1);
                                    }
                                    println!("registered {id} -> {}", dir.display());
                                    ExitCode::SUCCESS
                                }
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        "remove" => {
                            let Some(id) = args.get(4) else {
                                return usage();
                            };
                            if args.len() > 5 {
                                return usage();
                            }
                            match registry.remove(id) {
                                Some(p) => {
                                    if let Err(e) = save_registry_file(&file, &registry) {
                                        eprintln!("refused: {e}");
                                        return ExitCode::from(1);
                                    }
                                    println!(
                                        "unregistered {} ({} left untouched)",
                                        p.id,
                                        p.path.display()
                                    );
                                    ExitCode::SUCCESS
                                }
                                None => {
                                    eprintln!("refused: prefix id {id:?} is not registered");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        _ => usage(),
                    };
                }
                Some("lifecycle") => {
                    let (Some(sub), Some(file)) = (args.get(2).map(String::as_str), args.get(3))
                    else {
                        return usage();
                    };
                    if sub == "status" {
                        // Read-only single-id join of the lifecycle
                        // ledger, the prefix registry, and a fresh
                        // inspection. Strict args are validated
                        // BEFORE loading any file, and nothing is
                        // ever created or written.
                        if args.len() != 6 {
                            return usage();
                        }
                        let reg_file = &args[4];
                        let id = &args[5];
                        if file.starts_with("--")
                            || reg_file.starts_with("--")
                            || id.starts_with("--")
                        {
                            return usage();
                        }
                        let (ledger, skipped, existed) =
                            match load_ledger_file(&PathBuf::from(file)) {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    return ExitCode::from(1);
                                }
                            };
                        if skipped > 0 {
                            eprintln!("warning: {skipped} corrupt ledger line(s) skipped");
                        }
                        if !existed {
                            eprintln!("refused: ledger {file} does not exist");
                            return ExitCode::from(1);
                        }
                        let (registry, rskipped, rexisted) =
                            match load_registry_file(&PathBuf::from(reg_file)) {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    return ExitCode::from(1);
                                }
                            };
                        if rskipped > 0 {
                            eprintln!("warning: {rskipped} corrupt registry line(s) skipped");
                        }
                        if !rexisted {
                            eprintln!("refused: registry {reg_file} does not exist");
                            return ExitCode::from(1);
                        }
                        let Some(managed) = registry.get(id) else {
                            eprintln!("refused: prefix id {id:?} is not registered");
                            return ExitCode::from(1);
                        };
                        // A symlinked registered path is never
                        // inspected through the link: the target
                        // (which may not be Crabby's at all) stays
                        // untouched and unexamined.
                        let path_is_symlink = std::fs::symlink_metadata(&managed.path)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false);
                        let inspection = if path_is_symlink {
                            None
                        } else {
                            Some(inspect_prefix(&managed.path))
                        };
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        let status = crabby_compat::lifecycle_status::assess(
                            ledger.get(id),
                            managed,
                            inspection.as_ref(),
                            path_is_symlink,
                            now,
                        );
                        let text = crabby_compat::lifecycle_status::render(
                            &status,
                            managed,
                            inspection.as_ref(),
                        );
                        print!("{text}");
                        if !text.ends_with('\n') {
                            println!();
                        }
                        return if status.consistent() {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        };
                    }
                    let file = PathBuf::from(file);
                    let (mut ledger, skipped, existed) = match load_ledger_file(&file) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    if skipped > 0 {
                        eprintln!("warning: {skipped} corrupt ledger line(s) skipped");
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    return match sub {
                        "list" => {
                            if args.len() > 4 {
                                return usage();
                            }
                            if !existed {
                                println!("no ledger file yet ({}); 0 entries", file.display());
                                return ExitCode::SUCCESS;
                            }
                            for e in ledger.entries() {
                                println!(
                                    "{}  {}  {}",
                                    e.prefix_id,
                                    e.state.label(),
                                    e.updated_unix
                                );
                            }
                            println!("{} entr(ies)", ledger.entries().len());
                            ExitCode::SUCCESS
                        }
                        "register" => {
                            let Some(id) = args.get(4) else {
                                return usage();
                            };
                            if args.len() > 5 || id.starts_with("--") {
                                return usage();
                            }
                            match ledger.register(id, now) {
                                Ok(()) => match save_ledger_file(&file, &ledger) {
                                    Ok(()) => {
                                        println!("recorded {id} as planned (not initialized)");
                                        ExitCode::SUCCESS
                                    }
                                    Err(e) => {
                                        eprintln!("refused: {e}");
                                        ExitCode::from(1)
                                    }
                                },
                                Err(e) => {
                                    eprintln!("refused: {e}");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        "remove" => {
                            let Some(id) = args.get(4) else {
                                return usage();
                            };
                            if args.len() > 5 {
                                return usage();
                            }
                            match ledger.remove(id) {
                                Some(e) => {
                                    match save_ledger_file(&file, &ledger) {
                                        Ok(()) => {
                                            println!("forgot lifecycle record for {} (directory untouched)", e.prefix_id);
                                            ExitCode::SUCCESS
                                        }
                                        Err(e) => {
                                            eprintln!("refused: {e}");
                                            ExitCode::from(1)
                                        }
                                    }
                                }
                                None => {
                                    eprintln!("refused: no lifecycle recorded for {id:?}");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        "reconcile" | "adopt" => {
                            let Some(reg_file) = args.get(4) else {
                                return usage();
                            };
                            let only = args.get(5);
                            if args.len() > 6 || (sub == "reconcile" && only.is_some()) {
                                return usage();
                            }
                            let (registry, rskipped, rexisted) =
                                match load_registry_file(&PathBuf::from(reg_file)) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        eprintln!("refused: {e}");
                                        return ExitCode::from(1);
                                    }
                                };
                            if rskipped > 0 {
                                eprintln!("warning: {rskipped} corrupt registry line(s) skipped");
                            }
                            if !rexisted {
                                eprintln!("refused: registry {reg_file} does not exist");
                                return ExitCode::from(1);
                            }
                            if let Some(id) = only {
                                if registry.prefixes().iter().all(|p| &p.id != id) {
                                    eprintln!("refused: prefix id {id:?} is not registered");
                                    return ExitCode::from(1);
                                }
                            }
                            let mut drifted = 0usize;
                            for p in registry.prefixes() {
                                if let Some(id) = only {
                                    if &p.id != id {
                                        continue;
                                    }
                                }
                                let inspection = inspect_prefix(&p.path);
                                if sub == "reconcile" {
                                    let report = match ledger.get(&p.id) {
                                        Some(e) => e.reconcile(&inspection),
                                        None => crabby_compat::lifecycle::ReconcileReport {
                                            recorded: crabby_compat::lifecycle::LifecycleState::Planned,
                                            observed: observed_state(&inspection.health),
                                            drift: Some("no lifecycle recorded for this prefix; state is unproven".into()),
                                        },
                                    };
                                    match &report.drift {
                                        Some(d) => {
                                            drifted += 1;
                                            println!(
                                                "{}  recorded {}  observed {}  drift: {d}",
                                                p.id,
                                                report.recorded.label(),
                                                report.observed.label()
                                            );
                                        }
                                        None => {
                                            println!("{}  {}  ok", p.id, report.recorded.label())
                                        }
                                    }
                                } else {
                                    let unrecorded = ledger.get(&p.id).is_none();
                                    if unrecorded {
                                        let _ = ledger.register(&p.id, now);
                                    }
                                    let entry = ledger.get_mut(&p.id).unwrap();
                                    let report = entry.adopt_observed(&inspection, now);
                                    match &report.drift {
                                        Some(d) => {
                                            drifted += 1;
                                            println!(
                                                "{}  {} -> {}  adopted: {d}",
                                                p.id,
                                                report.recorded.label(),
                                                report.observed.label()
                                            );
                                        }
                                        None if unrecorded => {
                                            drifted += 1;
                                            println!(
                                                "{}  unrecorded -> {}  adopted",
                                                p.id,
                                                report.observed.label()
                                            );
                                        }
                                        None => {
                                            println!("{}  {}  ok", p.id, report.recorded.label())
                                        }
                                    }
                                }
                            }
                            if sub == "adopt" {
                                if let Err(e) = save_ledger_file(&file, &ledger) {
                                    eprintln!("refused: {e}");
                                    return ExitCode::from(1);
                                }
                            }
                            println!("{drifted} drifted");
                            ExitCode::SUCCESS
                        }
                        _ => usage(),
                    };
                }
                Some("status") => {
                    // Managed readiness: resolve <id> through
                    // the registry, then assess the registered
                    // directory read-only. Args are validated
                    // strictly before the registry is read, so
                    // a malformed invocation is usage (rc2)
                    // even when the registry path is bogus.
                    let (Some(registry_file), Some(id)) = (args.get(2), args.get(3)) else {
                        return usage();
                    };
                    if args.len() != 4
                        || registry_file.is_empty()
                        || id.is_empty()
                        || registry_file.starts_with("--")
                        || id.starts_with("--")
                    {
                        return usage();
                    }
                    let (registry, skipped, _existed) =
                        match load_registry_file(std::path::Path::new(registry_file)) {
                            Ok(v) => v,
                            Err(e) => {
                                eprintln!("refused: {e}");
                                return ExitCode::from(1);
                            }
                        };
                    if skipped > 0 {
                        eprintln!("warning: {skipped} corrupt registry line(s) skipped");
                    }
                    let Some(prefix) = registry.get(id) else {
                        eprintln!("refused: prefix id {id:?} is not registered");
                        return ExitCode::from(1);
                    };
                    let status = assess_prefix(prefix);
                    print!("{}", status.render());
                    return if status.is_ready() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    };
                }
                Some("inspect") => {}
                _ => return usage(),
            }
            if args.len() != 3 {
                return usage();
            }
            let Some(dir) = args.get(2) else {
                return usage();
            };
            let got = inspect_prefix(&PathBuf::from(dir));
            println!("path: {}", got.path.display());
            println!("kind: {}", got.kind.map(|k| k.label()).unwrap_or("unknown"));
            println!("health: {}", got.health.label());
            println!(
                "lifecycle state supported by inspection: {}",
                observed_state(&got.health).label()
            );
            if let Some(arch) = got.arch {
                println!("arch (inferred): {}", arch.label());
            }
            if let Some(v) = &got.windows_version {
                println!("windows version (user.reg): {v}");
            }
            if let Some(v) = &got.proton_version {
                println!("proton version file: {v}");
            }
            for m in &got.drive_mappings {
                println!("drive {}: -> {}", m.letter, m.target.display());
            }
            println!(
                "size: {} MiB{}",
                got.size_bytes / (1024 * 1024),
                if got.size_truncated {
                    " (at least)"
                } else {
                    ""
                }
            );
            for w in &got.warnings {
                println!("warning: {w}");
            }
            ExitCode::SUCCESS
        }
        Some("image") if args.get(1).map(String::as_str) == Some("status") => {
            // Managed image readiness: resolve a registered
            // image and assess it read-only. Flagless, so the
            // exact shape is validated before the registry
            // file is touched: a malformed invocation is a
            // usage error (rc2) even when the registry does
            // not exist.
            let [_, _, reg_file, id] = args.as_slice() else {
                return usage();
            };
            if reg_file.is_empty()
                || id.is_empty()
                || reg_file.starts_with('-')
                || id.starts_with('-')
            {
                return usage();
            }
            let (registry, skipped, existed) =
                match load_image_registry_file(std::path::Path::new(reg_file)) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("cannot read registry {reg_file}: {e}");
                        return ExitCode::from(1);
                    }
                };
            if !existed {
                eprintln!("cannot read registry {reg_file}: does not exist");
                return ExitCode::from(1);
            }
            if skipped > 0 {
                println!("warning: {skipped} registry line(s) skipped as invalid");
            }
            let Some(image) = registry.image(id) else {
                eprintln!(
                    "image {id:?} is not registered; \
                     run `crabby-compat image registry list {reg_file}` to see registered ids"
                );
                return ExitCode::from(1);
            };
            let status = assess_image(&registry, image);
            let rendered = status.render(image);
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            if status.is_ready() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some("image") if args.get(1).map(String::as_str) == Some("registry") => {
            // Image registry file surface: list/orphans are
            // read-only and never create the file; add inspects
            // before registering; remove unregisters only (the
            // disk file is untouched, and removal is refused
            // while snapshots are registered against the image).
            let (Some(op), Some(reg_file)) = (args.get(2), args.get(3)) else {
                return usage();
            };
            let reg_path = std::path::Path::new(reg_file);
            let (mut registry, skipped, existed) = match load_image_registry_file(reg_path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read registry {reg_file}: {e}");
                    return ExitCode::from(1);
                }
            };
            if skipped > 0 {
                println!("warning: {skipped} registry line(s) skipped as invalid");
            }
            match op.as_str() {
                "list" if args.len() == 4 => {
                    if !existed {
                        println!("registry {reg_file} does not exist yet (0 images)");
                    }
                    for image in registry.images() {
                        println!(
                            "{}  {}  guest={}  snapshots={}  {}",
                            esc_display(&image.id),
                            esc_display(&image.name),
                            image.guest.label(),
                            registry.snapshots_for(&image.id).len(),
                            esc_display(&image.path.to_string_lossy())
                        );
                    }
                    println!(
                        "{} image(s), {} snapshot(s)",
                        registry.images().len(),
                        registry.snapshots().len()
                    );
                    ExitCode::SUCCESS
                }
                "orphans" if args.len() == 4 => {
                    let orphans = registry.orphaned_entries();
                    if orphans.is_empty() {
                        println!("no orphaned registry entries");
                    }
                    for orphan in &orphans {
                        println!("orphan: {orphan}");
                    }
                    ExitCode::SUCCESS
                }
                "add" => {
                    let Some(disk) = args.get(4).filter(|v| !v.starts_with("--")) else {
                        return usage();
                    };
                    let mut name: Option<String> = None;
                    let mut guest = GuestOs::Windows;
                    let mut guest_seen = false;
                    let mut i = 5;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--name" => {
                                if name.is_some() {
                                    eprintln!("--name given twice");
                                    return usage();
                                }
                                match args.get(i + 1).filter(|v| !v.starts_with("--")) {
                                    Some(v) => name = Some(v.clone()),
                                    None => return usage(),
                                }
                                i += 1;
                            }
                            "--guest" => {
                                if guest_seen {
                                    eprintln!("--guest given twice");
                                    return usage();
                                }
                                guest_seen = true;
                                match args.get(i + 1).map(String::as_str) {
                                    Some("windows") => guest = GuestOs::Windows,
                                    Some("linux") => guest = GuestOs::Linux,
                                    _ => return usage(),
                                }
                                i += 1;
                            }
                            _ => return usage(),
                        }
                        i += 1;
                    }
                    let disk_path = PathBuf::from(disk);
                    let name = name.unwrap_or_else(|| {
                        disk_path
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "image".into())
                    });
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    match register_image_path(&mut registry, &disk_path, &name, guest, now) {
                        Ok((id, warnings)) => {
                            for w in &warnings {
                                println!("warning: {w}");
                            }
                            match save_image_registry_file(reg_path, &registry) {
                                Ok(()) => {
                                    println!("registered image {id} in {reg_file}");
                                    ExitCode::SUCCESS
                                }
                                Err(e) => {
                                    eprintln!("cannot write registry: {e}");
                                    ExitCode::from(1)
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    }
                }
                "remove" if args.len() == 5 => {
                    let id = &args[4];
                    match registry.remove_image(id) {
                        Ok(image) => match save_image_registry_file(reg_path, &registry) {
                            Ok(()) => {
                                println!(
                                    "unregistered image {} ({} left untouched)",
                                    image.id,
                                    image.path.display()
                                );
                                ExitCode::SUCCESS
                            }
                            Err(e) => {
                                eprintln!("cannot write registry: {e}");
                                ExitCode::from(1)
                            }
                        },
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    }
                }
                _ => usage(),
            }
        }
        Some("image") if args.get(1).map(String::as_str) == Some("reconcile") => {
            // Merge a saved `qemu-img snapshot -l` listing into a
            // registry file. Dry-run prints the report only;
            // --write rewrites the registry (never deletes).
            let (Some(reg_file), Some(image_id), Some(list_file)) =
                (args.get(2), args.get(3), args.get(4))
            else {
                return usage();
            };
            let write = match args.get(5).map(String::as_str) {
                None => false,
                Some("--write") if args.len() == 6 => true,
                _ => return usage(),
            };
            let Ok(list_text) =
                read_bounded_text(std::path::Path::new(list_file), MAX_TEXT_INPUT_BYTES)
            else {
                eprintln!(
                    "cannot read snapshot-list file (missing, non-regular, or over the size limit)"
                );
                return ExitCode::from(1);
            };
            let (mut registry, skipped_lines, existed) =
                match load_image_registry_file(std::path::Path::new(reg_file)) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("cannot read registry {reg_file}: {e}");
                        return ExitCode::from(1);
                    }
                };
            if !existed {
                eprintln!("cannot read registry {reg_file}: does not exist");
                return ExitCode::from(1);
            }
            if skipped_lines > 0 {
                println!("warning: {skipped_lines} registry line(s) skipped as invalid");
            }
            let listing = parse_qemu_snapshot_list(&list_text);
            match reconcile_internal_snapshots(&mut registry, image_id, &listing) {
                Ok(report) => {
                    for (label, tags) in [
                        ("added", &report.added),
                        ("present", &report.present),
                        ("stale (kept)", &report.stale),
                        ("external overlay (untouched)", &report.external_untouched),
                    ] {
                        println!("{label}: {}", tags.join(", "));
                    }
                    for s in &report.skipped {
                        println!("skipped: {s}");
                    }
                    if write {
                        match save_image_registry_file(std::path::Path::new(reg_file), &registry) {
                            Ok(()) => println!("registry written: {reg_file}"),
                            Err(e) => {
                                eprintln!("cannot write registry: {e}");
                                return ExitCode::from(1);
                            }
                        }
                    } else {
                        println!("dry run: registry not modified (pass --write to save)");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("reconcile failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("image") if args.get(1).map(String::as_str) == Some("create") => {
            // Guarded creation: dry-run plan by default; --execute
            // spawns the probed qemu-img after the executor
            // re-checks that the destination still does not exist.
            let (Some(path), Some(size)) = (args.get(2), args.get(3)) else {
                return usage();
            };
            let mut format = None;
            let mut execute_flag = false;
            let mut i = 4;
            while i < args.len() {
                match args[i].as_str() {
                    "--execute" => {
                        if execute_flag {
                            eprintln!("--execute given twice");
                            return usage();
                        }
                        execute_flag = true;
                    }
                    "--format" => {
                        if format.is_some() {
                            eprintln!("--format given twice");
                            return usage();
                        }
                        format = match args.get(i + 1).map(String::as_str) {
                            Some("qcow2") => Some(ImageFormat::Qcow2),
                            Some("raw") => Some(ImageFormat::Raw),
                            _ => return usage(),
                        };
                        i += 1;
                    }
                    _ => return usage(),
                }
                i += 1;
            }
            let dest = PathBuf::from(path);
            let format = format.unwrap_or_else(|| {
                if path.to_ascii_lowercase().ends_with(".img")
                    || path.to_ascii_lowercase().ends_with(".raw")
                {
                    ImageFormat::Raw
                } else {
                    ImageFormat::Qcow2
                }
            });
            let size_bytes = match parse_image_size(size) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let tools = probe_tools(&roots.path_dirs);
            let probed = tools
                .qemu_img
                .path
                .as_ref()
                .map(|f| f.to_string_lossy().into_owned());
            if execute_flag && probed.is_none() {
                eprintln!("{}", tools.qemu_img.describe());
                return ExitCode::from(1);
            }
            let qemu_img = probed.clone().unwrap_or_else(|| "qemu-img".to_string());
            match plan_create_image(&dest, format, size_bytes, &qemu_img) {
                Ok(plan) => {
                    for s in &plan.steps {
                        println!("{s}");
                    }
                    if let Some(argv) = &plan.argv {
                        println!("argv: {}", argv.join(" "));
                    }
                    for w in &plan.warnings {
                        println!("warning: {w}");
                    }
                    if probed.is_none() {
                        // No qemu-img to validate against; the plan
                        // above is the dry-run output.
                        println!(
                            "dry run: nothing created (qemu-img not found; --execute would refuse)"
                        );
                        return ExitCode::SUCCESS;
                    }
                    let mode = if execute_flag {
                        ExecMode::Execute
                    } else {
                        ExecMode::DryRun
                    };
                    match execute_image_plan(&plan, mode) {
                        Ok(outcome) => {
                            print_outcome(&outcome);
                            if !execute_flag {
                                println!(
                                    "dry run: nothing created (pass --execute to run qemu-img)"
                                );
                            }
                            outcome_exit_code(&outcome)
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        }
                    }
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Some("image")
            if matches!(
                args.get(1).map(String::as_str),
                Some(
                    "snapshot-create" | "snapshot-revert" | "snapshot-delete" | "clone" | "resize"
                )
            ) =>
        {
            image_op(&args, &roots)
        }
        Some("image") => {
            if args.get(1).map(String::as_str) != Some("inspect") || args.len() != 3 {
                return usage();
            }
            let Some(file) = args.get(2) else {
                return usage();
            };
            let path = PathBuf::from(file);
            let got = inspect_image(&path);
            println!("path: {}", got.path.display());
            println!(
                "format: {}{}",
                got.format.label(),
                if got.format_verified {
                    " (verified by header)"
                } else {
                    " (by extension only)"
                }
            );
            println!(
                "size on disk: {} MiB",
                got.size_on_disk_bytes / (1024 * 1024)
            );
            if let Some(h) = &got.qcow2 {
                println!("qcow2 version: {}", h.version);
                println!(
                    "virtual size: {} GiB",
                    h.virtual_size_bytes / (1024 * 1024 * 1024)
                );
                println!("internal snapshots: {}", h.internal_snapshots);
                if let Some(backing) = &h.backing_file {
                    println!("backing file: {backing}");
                }
            }
            match validate_backing_chain_detailed(&path) {
                Ok((chain, chain_warnings)) => {
                    println!("backing chain: {} image(s), ok", chain.len());
                    for w in &chain_warnings {
                        println!("warning: {w}");
                    }
                }
                Err(e) => println!("backing chain: {e}"),
            }
            for w in &got.warnings {
                println!("warning: {w}");
            }
            if got.exists {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some("media") => {
            if args.get(1).map(String::as_str) != Some("inspect") || args.len() != 3 {
                return usage();
            }
            let path = PathBuf::from(&args[2]);
            match inspect_iso(&path) {
                Ok(got) => {
                    println!("path: {}", got.path.display());
                    println!("volume label: {}", got.volume_label);
                    if !got.system_id.is_empty() {
                        println!("system id: {}", got.system_id);
                    }
                    println!(
                        "size: {} bytes on disk, {} declared by the volume",
                        got.file_size_bytes, got.declared_size_bytes
                    );
                    println!(
                        "bootable (El Torito): {}",
                        if got.bootable { "yes" } else { "no" }
                    );
                    println!("joliet: {}", if got.joliet { "yes" } else { "no" });
                    for e in &got.root_entries {
                        println!(
                            "  {}{} ({} bytes)",
                            e.name,
                            if e.is_dir { "/" } else { "" },
                            e.size_bytes
                        );
                    }
                    if got.looks_like_windows_install_media() {
                        println!(
                            "windows install-media markers: {}",
                            got.windows_markers.join(", ")
                        );
                    }
                    for w in &got.warnings {
                        println!("warning: {w}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("refused: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("gaming") => {
            if args.get(1).map(String::as_str) == Some("status") {
                return gaming_status_cli(&args[2..]);
            }
            if args.get(1).map(String::as_str) != Some("import") {
                return usage();
            }
            let Some(file) = args.get(2) else {
                return usage();
            };
            let mut program: Option<PathBuf> = None;
            let mut store_path: Option<PathBuf> = None;
            let mut execute = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--program" | "--store" => {
                        let flag = args[i].clone();
                        i += 1;
                        match args.get(i) {
                            Some(p) if !p.starts_with("--") => {
                                let slot = if flag == "--program" {
                                    &mut program
                                } else {
                                    &mut store_path
                                };
                                if slot.is_some() {
                                    eprintln!("repeated flag {flag}");
                                    return usage();
                                }
                                *slot = Some(PathBuf::from(p));
                            }
                            _ => return usage(),
                        }
                    }
                    "--execute" => {
                        if execute {
                            eprintln!("repeated flag --execute");
                            return usage();
                        }
                        execute = true;
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            if execute && store_path.is_none() {
                eprintln!("--execute needs --store FILE (nothing else is written)");
                return usage();
            }
            let text = match read_bounded_text(std::path::Path::new(file), MAX_TEXT_INPUT_BYTES) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("cannot read {file}: {e}");
                    return ExitCode::from(1);
                }
            };
            let import = match parse_gaming_compat(&text) {
                Ok(v) => v,
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    return ExitCode::from(1);
                }
            };
            println!(
                "gaming compat profiles: {} (default: {}), game assignments: {}",
                import.profiles.len(),
                import.default_profile_id.as_deref().unwrap_or("none"),
                import.games.len()
            );
            for p in &import.profiles {
                println!(
                    "  {}  {}  runtime={} version={} dxvk={} vkd3d={} prefix={}",
                    p.id,
                    p.name,
                    p.runtime.as_str(),
                    if p.version.is_empty() {
                        "-"
                    } else {
                        &p.version
                    },
                    p.dxvk,
                    p.vkd3d,
                    if p.prefix.is_empty() { "-" } else { &p.prefix }
                );
            }
            let (store, notes) = match gaming_import_to_store(&import, &roots.home) {
                Ok(v) => v,
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    return ExitCode::from(1);
                }
            };
            for n in &notes {
                println!("note: {n}");
            }
            if let Some(program) = &program {
                let resolved = store.resolve(program);
                println!("program: {}", program.display());
                for line in &resolved.provenance {
                    println!("  {line}");
                }
                println!("  runtime: {:?}", resolved.settings.runtime);
                println!(
                    "  dxvk={:?} vkd3d={:?} esync={:?} fsync={:?}",
                    resolved.settings.dxvk,
                    resolved.settings.vkd3d,
                    resolved.settings.esync,
                    resolved.settings.fsync
                );
                if !resolved.settings.env.is_empty() {
                    println!("  env: {:?}", resolved.settings.env);
                }
                if !resolved.settings.args.is_empty() {
                    println!("  args: {:?}", resolved.settings.args);
                }
            }
            if let Some(store_path) = &store_path {
                let (mut existing, skipped, existed) =
                    match load_profile_store_for_merge(store_path) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("refused: cannot load {}: {e}", store_path.display());
                            return ExitCode::from(1);
                        }
                    };
                if skipped > 0 {
                    // Writing back would silently drop the corrupt
                    // lines (and any profiles they belonged to).
                    eprintln!(
                        "refused: {} has {skipped} corrupt line(s); fix or remove it before merging",
                        store_path.display()
                    );
                    return ExitCode::from(1);
                }
                let merge = merge_import_into_store(&mut existing, store);
                if !merge.failed.is_empty() {
                    for failure in &merge.failed {
                        eprintln!("refused: gaming merge failed: {failure}");
                    }
                    eprintln!(
                        "refused: merge aborted, {} left unchanged (nothing written)",
                        store_path.display()
                    );
                    return ExitCode::from(1);
                }
                println!(
                    "store {} ({}): add {:?}, replace {:?}, keep {} existing, global {}",
                    store_path.display(),
                    if existed { "exists" } else { "new" },
                    merge.added,
                    merge.replaced,
                    merge.kept,
                    if merge.global_replaced {
                        "replaced by imported default"
                    } else {
                        "kept"
                    }
                );
                if execute {
                    match save_merged_profile_store(store_path, &existing) {
                        Ok(()) => {
                            println!("merged profile store written: {}", store_path.display());
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("refused: cannot write {}: {e}", store_path.display());
                            return ExitCode::from(1);
                        }
                    }
                }
                println!("dry run: merge plan only, nothing was written");
                return ExitCode::SUCCESS;
            }
            println!("dry run: nothing was written or launched");
            ExitCode::SUCCESS
        }
        Some("qmp") => match args.get(1).map(String::as_str) {
            Some("plan") => {
                // set-password takes its ticket from a file, never
                // argv: qmp plan set-password spice|vnc
                //   --password-file FILE [--keep-connected]
                if args.get(2).map(String::as_str) == Some("set-password") {
                    let Some(protocol) = args.get(3).and_then(|p| PasswordProtocol::parse(p))
                    else {
                        return usage();
                    };
                    let mut password_file: Option<String> = None;
                    let mut connected = false;
                    let mut i = 4;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--password-file" => {
                                if password_file.is_some() {
                                    eprintln!("--password-file given twice");
                                    return usage();
                                }
                                let Some(file) = password_file_value(&args, i) else {
                                    eprintln!("--password-file needs a path");
                                    return usage();
                                };
                                password_file = Some(file.to_string());
                                i += 1;
                            }
                            "--keep-connected" => {
                                if connected {
                                    eprintln!("--keep-connected given twice");
                                    return usage();
                                }
                                connected = true;
                            }
                            flag => {
                                eprintln!("unknown argument {flag}");
                                return usage();
                            }
                        }
                        i += 1;
                    }
                    let Some(file) = password_file else {
                        eprintln!("set-password needs --password-file (ticket never in argv)");
                        return usage();
                    };
                    let password = match read_password_file(&file) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    let command = QmpCommand::SetPassword {
                        protocol,
                        password,
                        connected,
                    };
                    return match command.encode_redacted(1) {
                        Ok(line) => {
                            println!("{line}");
                            for note in command.notes() {
                                println!("note: {note}");
                            }
                            println!("dry run: no socket opened, nothing sent");
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            ExitCode::from(1)
                        }
                    };
                }
                // Per-command arity: snapshot commands need
                // <tag> [vmstate]; others take neither.
                // Excess/missing positionals are usage (rc2).
                let Some(command_name) = args.get(2).map(String::as_str) else {
                    return usage();
                };
                if !qmp_positional_arity_ok(command_name, args.len().saturating_sub(3)) {
                    eprintln!(
                        "qmp plan {command_name}: snapshot commands take <tag> [vmstate], \
                         other commands take neither"
                    );
                    return usage();
                }
                let tag = args.get(3).cloned().unwrap_or_default();
                let vmstate = args.get(4).cloned().unwrap_or_else(|| "disk0".to_string());
                let command = match args.get(2).map(String::as_str) {
                    Some("capabilities") => QmpCommand::Capabilities,
                    Some("query-status") => QmpCommand::QueryStatus,
                    Some("stop") => QmpCommand::Stop,
                    Some("cont") => QmpCommand::Cont,
                    Some("powerdown") => QmpCommand::SystemPowerdown,
                    Some("quit") => QmpCommand::Quit,
                    Some("snapshot-save") => QmpCommand::SnapshotSave { tag, vmstate },
                    Some("snapshot-load") => QmpCommand::SnapshotLoad { tag, vmstate },
                    Some("snapshot-delete") => QmpCommand::SnapshotDelete { tag, vmstate },
                    _ => return usage(),
                };
                match command.encode_redacted(1) {
                    Ok(line) => {
                        println!("{line}");
                        for note in command.notes() {
                            println!("note: {note}");
                        }
                        println!("dry run: no socket opened, nothing sent");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("refused: {e}");
                        ExitCode::from(1)
                    }
                }
            }
            Some("exec") => {
                let Some(socket) = args.get(2) else {
                    return usage();
                };
                let mut positional: Vec<String> = Vec::new();
                let mut execute = false;
                let mut timeout_secs: Option<u64> = None;
                let mut password_file: Option<String> = None;
                let mut keep_connected = false;
                let mut i = 3;
                while i < args.len() {
                    match args[i].as_str() {
                        "--password-file" => {
                            if password_file.is_some() {
                                eprintln!("--password-file given twice");
                                return usage();
                            }
                            let Some(file) = password_file_value(&args, i) else {
                                eprintln!("--password-file needs a path");
                                return usage();
                            };
                            password_file = Some(file.to_string());
                            i += 1;
                        }
                        "--keep-connected" => {
                            if keep_connected {
                                eprintln!("--keep-connected given twice");
                                return usage();
                            }
                            keep_connected = true;
                        }
                        "--execute" => {
                            if execute {
                                eprintln!("--execute given twice");
                                return usage();
                            }
                            execute = true;
                        }
                        "--timeout-secs" => {
                            if timeout_secs.is_some() {
                                eprintln!("--timeout-secs given twice");
                                return usage();
                            }
                            let Some(n) = args.get(i + 1).and_then(|v| v.parse::<u64>().ok())
                            else {
                                eprintln!("--timeout-secs needs a number");
                                return usage();
                            };
                            if n == 0 || n > 3600 {
                                eprintln!("--timeout-secs must be 1..=3600");
                                return usage();
                            }
                            timeout_secs = Some(n);
                            i += 1;
                        }
                        flag if flag.starts_with("--") => {
                            eprintln!("unknown flag {flag}");
                            return usage();
                        }
                        other => positional.push(other.to_string()),
                    }
                    i += 1;
                }
                let tag = positional.get(1).cloned().unwrap_or_default();
                let vmstate = positional
                    .get(2)
                    .cloned()
                    .unwrap_or_else(|| "disk0".to_string());
                // Per-command arity (set-password keeps its
                // own protocol-positional check below):
                // snapshot commands need <tag> [vmstate],
                // others take neither; excess is usage (rc2).
                match positional.first().map(String::as_str) {
                    Some("set-password") => {}
                    Some(command_name)
                        if qmp_positional_arity_ok(command_name, positional.len() - 1) => {}
                    _ => {
                        eprintln!(
                            "qmp exec: snapshot commands take <tag> [vmstate], \
                             other commands take neither"
                        );
                        return usage();
                    }
                }
                let is_set_password =
                    positional.first().map(String::as_str) == Some("set-password");
                if is_set_password != password_file.is_some() {
                    eprintln!("--password-file is required for set-password and refused otherwise");
                    return usage();
                }
                if keep_connected && !is_set_password {
                    eprintln!("--keep-connected only applies to set-password");
                    return usage();
                }
                let command = match positional.first().map(String::as_str) {
                    Some("capabilities") => QmpCommand::Capabilities,
                    Some("query-status") => QmpCommand::QueryStatus,
                    Some("stop") => QmpCommand::Stop,
                    Some("cont") => QmpCommand::Cont,
                    Some("powerdown") => QmpCommand::SystemPowerdown,
                    Some("quit") => QmpCommand::Quit,
                    Some("snapshot-save") => QmpCommand::SnapshotSave { tag, vmstate },
                    Some("snapshot-load") => QmpCommand::SnapshotLoad { tag, vmstate },
                    Some("snapshot-delete") => QmpCommand::SnapshotDelete { tag, vmstate },
                    Some("set-password") => {
                        let Some(protocol) =
                            positional.get(1).and_then(|p| PasswordProtocol::parse(p))
                        else {
                            return usage();
                        };
                        if positional.len() != 2 {
                            return usage();
                        }
                        let password = match read_password_file(password_file.as_deref().unwrap()) {
                            Ok(p) => p,
                            Err(e) => {
                                eprintln!("refused: {e}");
                                return ExitCode::from(1);
                            }
                        };
                        QmpCommand::SetPassword {
                            protocol,
                            password,
                            connected: keep_connected,
                        }
                    }
                    _ => return usage(),
                };
                if !execute {
                    match command.encode_redacted(2) {
                        Ok(line) => {
                            println!("would connect to QMP socket {socket}");
                            println!("would send {line}");
                            for note in command.notes() {
                                println!("note: {note}");
                            }
                            println!("dry run: no socket opened, nothing sent (pass --execute)");
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            ExitCode::from(1)
                        }
                    }
                } else {
                    match qmp_exec_unix(
                        std::path::Path::new(socket),
                        &command,
                        Duration::from_secs(timeout_secs.unwrap_or(10)),
                    ) {
                        Ok(outcome) => {
                            println!("{}", outcome.describe());
                            if matches!(outcome.response, QmpMessage::Error { .. }) {
                                ExitCode::from(1)
                            } else {
                                ExitCode::SUCCESS
                            }
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
            }
            Some("check") => {
                if args.len() != 3 {
                    return usage();
                }
                let Some(file) = args.get(2) else {
                    return usage();
                };
                let text = match read_capped(std::path::Path::new(file), 1024 * 1024) {
                    Ok(Some(bytes)) => match String::from_utf8(bytes) {
                        Ok(t) => t,
                        Err(_) => {
                            eprintln!("refused: transcript is not valid UTF-8");
                            return ExitCode::from(1);
                        }
                    },
                    Ok(None) => {
                        eprintln!("refused: transcript over the 1 MiB check cap");
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("cannot read transcript: {e}");
                        return ExitCode::from(1);
                    }
                };
                let mut session = QmpSession::new();
                for (n, raw) in text.lines().enumerate() {
                    let line = raw.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let result = if let Some(sent) = line.strip_prefix("> ") {
                        parse_outbound(sent).and_then(|(cmd, id)| {
                            session
                                .on_send(&cmd, id)
                                .map(|_| format!("sent {} id={id}", cmd.execute_name()))
                        })
                    } else if let Some(received) = line.strip_prefix("< ") {
                        parse_message(received).and_then(|msg| session.on_receive(&msg))
                    } else {
                        Err("line must start with '> ' (sent) or '< ' (received)".into())
                    };
                    match result {
                        Ok(summary) => println!("{}: {summary}", n + 1),
                        Err(e) => {
                            eprintln!("refused at line {}: {e}", n + 1);
                            return ExitCode::from(1);
                        }
                    }
                }
                println!(
                    "ok: negotiated={}, {} pending, {} event(s); nothing was sent",
                    session.is_negotiated(),
                    session.pending_count(),
                    session.events_seen.len()
                );
                ExitCode::SUCCESS
            }
            _ => usage(),
        },
        Some("profile") => profile_cli(&args, &roots),
        Some("spice") => {
            if args.get(1).map(String::as_str) == Some("client") {
                return spice_client_cli(&args);
            }
            if args.get(1).map(String::as_str) != Some("plan") {
                return usage();
            }
            let mut req = SpiceRequest::default();
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                let flag = args[i].as_str();
                if seen.contains(&flag) {
                    eprintln!("repeated flag {flag}");
                    return usage();
                }
                if spice_listen_conflict(&seen, flag) {
                    eprintln!("--port and --socket conflict; give only one");
                    return usage();
                }
                seen.push(flag);
                // A value flag must not swallow the next flag as
                // its value (e.g. --ticket --no-vdagent).
                let value = args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
                match flag {
                    "--guest" => {
                        match value.as_deref() {
                            Some("windows") => req.guest = GuestOs::Windows,
                            Some("linux") => req.guest = GuestOs::Linux,
                            _ => return usage(),
                        }
                        i += 1;
                    }
                    "--port" => {
                        let Some(n) = value.and_then(|v| v.parse::<u16>().ok()) else {
                            return usage();
                        };
                        req.listen = SpiceListen::LoopbackTcp { port: n };
                        i += 1;
                    }
                    "--socket" => {
                        let Some(p) = value else { return usage() };
                        req.listen = SpiceListen::UnixSocket {
                            path: PathBuf::from(p),
                        };
                        i += 1;
                    }
                    "--display" => {
                        match value.as_deref() {
                            Some("qxl") => req.display = SpiceDisplay::Qxl,
                            Some("virtio-gpu") => req.display = SpiceDisplay::VirtioGpu,
                            _ => return usage(),
                        }
                        i += 1;
                    }
                    "--ticket" => {
                        let Some(pw) = value else { return usage() };
                        if req.ticket.is_some() {
                            eprintln!("--ticket and --ticket-file are mutually exclusive");
                            return usage();
                        }
                        eprintln!(
                            "warning: --ticket puts the SPICE ticket in argv (visible in ps \
                             and shell history); prefer --ticket-file"
                        );
                        req.ticket = Some(pw);
                        i += 1;
                    }
                    "--ticket-file" => {
                        let Some(p) = value else { return usage() };
                        if req.ticket.is_some() {
                            eprintln!("--ticket and --ticket-file are mutually exclusive");
                            return usage();
                        }
                        match read_ticket_file(std::path::Path::new(&p)) {
                            Ok(ticket) => req.ticket = Some(ticket),
                            Err(e) => {
                                eprintln!("{e}");
                                return usage();
                            }
                        }
                        i += 1;
                    }
                    "--compression" => {
                        let Some(m) = value else { return usage() };
                        req.image_compression = m;
                        i += 1;
                    }
                    "--no-vdagent" => req.vdagent = false,
                    "--no-clipboard" => {
                        req.clipboard = ClipboardPolicy {
                            enabled: false,
                            host_to_guest: false,
                            guest_to_host: false,
                            max_bytes: 0,
                        }
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            match plan_spice(&req) {
                Ok(plan) => {
                    for fragment in &plan.qemu_fragments {
                        // Never print the ticket: the fragment is
                        // secret-bearing (see plan warning).
                        let shown = match fragment.split_once(",password=") {
                            Some((head, _)) => format!("{head},password=<redacted>"),
                            None => fragment.clone(),
                        };
                        println!("qemu: {shown}");
                    }
                    for step in &plan.steps {
                        println!("  step: {step}");
                    }
                    for warning in &plan.warnings {
                        println!("  warning: {warning}");
                    }
                    println!("dry run: nothing was spawned or connected");
                    ExitCode::SUCCESS
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Some("looking-glass") => {
            let (prepare, write_config, client) = match args.get(1).map(String::as_str) {
                Some("plan") => (false, false, false),
                Some("prepare") => (true, false, false),
                Some("write-config") => (false, true, false),
                Some("client") => (false, false, true),
                _ => return usage(),
            };
            let mut execute = false;
            let mut timeout_secs: Option<u64> = None;
            let mut client_seen = false;
            let mut client_dir: Option<PathBuf> = None;
            let mut tmpfiles_dir: Option<PathBuf> = None;
            let mut config_user: Option<String> = None;
            let mut req = LookingGlassRequest::default();
            let mut seen: Vec<&str> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                let flag = args[i].as_str();
                if matches!(
                    flag,
                    "--width"
                        | "--height"
                        | "--refresh"
                        | "--shm"
                        | "--spice-port"
                        | "--no-spice"
                        | "--guest"
                ) {
                    if seen.contains(&flag) {
                        eprintln!("{flag} given twice");
                        return usage();
                    }
                    if (flag == "--spice-port" && seen.contains(&"--no-spice"))
                        || (flag == "--no-spice" && seen.contains(&"--spice-port"))
                    {
                        eprintln!("--spice-port and --no-spice conflict");
                        return usage();
                    }
                    seen.push(flag);
                }
                let value = |i: &usize| args.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
                match flag {
                    "--width" | "--height" | "--refresh" => {
                        let Some(n) = value(&i).and_then(|v| v.parse::<u32>().ok()) else {
                            eprintln!("{flag} needs a number");
                            return usage();
                        };
                        match flag {
                            "--width" => req.width = n,
                            "--height" => req.height = n,
                            _ => req.refresh_hz = n,
                        }
                        i += 1;
                    }
                    "--shm" => {
                        let Some(p) = value(&i) else { return usage() };
                        req.shm_path = PathBuf::from(p);
                        i += 1;
                    }
                    "--spice-port" => {
                        let Some(n) = value(&i).and_then(|v| v.parse::<u16>().ok()) else {
                            eprintln!("--spice-port needs a number");
                            return usage();
                        };
                        req.spice_port = Some(n);
                        i += 1;
                    }
                    "--no-spice" => req.spice_port = None,
                    "--execute" => {
                        if !(prepare || write_config || client) || execute {
                            eprintln!(
                                "--execute is prepare/write-config/client-only and may appear once"
                            );
                            return usage();
                        }
                        execute = true;
                    }
                    "--client" | "--timeout-secs" => {
                        if !client {
                            eprintln!("{flag} is client-only");
                            return usage();
                        }
                        let Some(v) = value(&i) else { return usage() };
                        if flag == "--client" {
                            if client_seen {
                                eprintln!("--client may appear once");
                                return usage();
                            }
                            client_seen = true;
                            req.client_binary = v;
                        } else {
                            let Ok(n) = v.parse::<u64>() else {
                                eprintln!("--timeout-secs needs a number");
                                return usage();
                            };
                            if timeout_secs.is_some() {
                                eprintln!("--timeout-secs may appear once");
                                return usage();
                            }
                            timeout_secs = Some(n);
                        }
                        i += 1;
                    }
                    "--client-dir" | "--tmpfiles-dir" | "--user" => {
                        if flag == "--client-dir" {
                            if !(write_config || client) {
                                eprintln!("--client-dir is write-config/client-only");
                                return usage();
                            }
                        } else if !write_config {
                            eprintln!("{flag} is write-config-only");
                            return usage();
                        }
                        let Some(v) = value(&i) else { return usage() };
                        let slot = match flag {
                            "--client-dir" => &mut client_dir,
                            "--tmpfiles-dir" => &mut tmpfiles_dir,
                            _ => {
                                if config_user.is_some() {
                                    eprintln!("--user may appear once");
                                    return usage();
                                }
                                config_user = Some(v);
                                i += 2;
                                continue;
                            }
                        };
                        if slot.is_some() {
                            eprintln!("{flag} may appear once");
                            return usage();
                        }
                        *slot = Some(PathBuf::from(v));
                        i += 1;
                    }
                    "--guest" => {
                        match value(&i).as_deref() {
                            Some("windows") => req.guest = GuestOs::Windows,
                            Some("linux") => req.guest = GuestOs::Linux,
                            _ => {
                                eprintln!("--guest needs windows|linux");
                                return usage();
                            }
                        }
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                }
                i += 1;
            }
            if client {
                let Some(client_dir) = client_dir else {
                    eprintln!("client needs --client-dir");
                    return usage();
                };
                return match plan_client_spawn(&req, &client_dir, &roots.path_dirs) {
                    Ok(plan) => {
                        println!(
                            "looking-glass client: {} (config {}, shm {} {} bytes)",
                            plan.argv.join(" "),
                            plan.client_ini_path.display(),
                            plan.shm_path.display(),
                            plan.shm_size_bytes
                        );
                        for (key, value) in &plan.env {
                            println!("  env {key}={value}");
                        }
                        for warning in &plan.warnings {
                            println!("  warning: {warning}");
                        }
                        if !execute {
                            println!(
                                "dry run: preflight passed, nothing was spawned (pass \
                                 --execute to start the client)"
                            );
                            return ExitCode::SUCCESS;
                        }
                        // A GUI client normally runs until closed;
                        // no --timeout-secs means wait for it.
                        let timeout = match timeout_secs {
                            // No --timeout-secs (or an explicit 0):
                            // wait for the GUI client to close.
                            None | Some(0) => std::time::Duration::from_secs(365 * 24 * 3600),
                            Some(n) => std::time::Duration::from_secs(n),
                        };
                        match spawn_client(&plan, timeout) {
                            Ok(outcome) => {
                                if !outcome.stdout.is_empty() {
                                    print!("{}", outcome.stdout);
                                }
                                if !outcome.stderr.is_empty() {
                                    eprint!("{}", outcome.stderr);
                                }
                                if outcome.truncated {
                                    eprintln!("(client output truncated at capture cap)");
                                }
                                if outcome.timed_out {
                                    eprintln!(
                                        "client killed after {}s timeout",
                                        timeout_secs.unwrap_or(0)
                                    );
                                    return ExitCode::from(1);
                                }
                                match outcome.exit_code {
                                    Some(0) => ExitCode::SUCCESS,
                                    Some(code) => {
                                        eprintln!("client exited with code {code}");
                                        ExitCode::from(1)
                                    }
                                    None => {
                                        eprintln!("client ended by signal");
                                        ExitCode::from(1)
                                    }
                                }
                            }
                            Err(errors) => {
                                for e in &errors {
                                    eprintln!("refused: {e}");
                                }
                                ExitCode::from(1)
                            }
                        }
                    }
                    Err(errors) => {
                        for e in &errors {
                            eprintln!("refused: {e}");
                        }
                        ExitCode::from(1)
                    }
                };
            }
            if write_config {
                let (Some(client_dir), Some(tmpfiles_dir), Some(user)) =
                    (client_dir, tmpfiles_dir, config_user)
                else {
                    eprintln!("write-config needs --client-dir, --tmpfiles-dir, and --user");
                    return usage();
                };
                return match config_contents(&req, &user) {
                    Ok((client_ini, tmpfiles)) => {
                        println!(
                            "looking-glass write-config: {}/client.ini and \
                             {}/crabby-looking-glass.conf",
                            client_dir.display(),
                            tmpfiles_dir.display()
                        );
                        println!("client.ini:\n{}", client_ini.trim_end());
                        println!("tmpfiles.d:\n{}", tmpfiles.trim_end());
                        if !execute {
                            println!(
                                "dry run: nothing was written (pass --execute to write; \
                                 differing existing files are refused)"
                            );
                            return ExitCode::SUCCESS;
                        }
                        match write_looking_glass_config(&req, &user, &client_dir, &tmpfiles_dir) {
                            Ok(written) => {
                                println!(
                                    "client.ini {} ({}); tmpfiles conf {} ({}); no tmpfiles \
                                     reload, no shm created, no client spawned",
                                    written.client_ini_path.display(),
                                    if written.client_ini_written {
                                        "written"
                                    } else {
                                        "already identical"
                                    },
                                    written.tmpfiles_path.display(),
                                    if written.tmpfiles_written {
                                        "written"
                                    } else {
                                        "already identical"
                                    }
                                );
                                ExitCode::SUCCESS
                            }
                            Err(errors) => {
                                for e in &errors {
                                    eprintln!("refused: {e}");
                                }
                                ExitCode::from(1)
                            }
                        }
                    }
                    Err(errors) => {
                        for e in &errors {
                            eprintln!("refused: {e}");
                        }
                        ExitCode::from(1)
                    }
                };
            }
            if prepare {
                return match plan_looking_glass(&req) {
                    Ok(plan) => {
                        println!(
                            "looking-glass prepare: shm {} MiB at {} (mode 0660)",
                            plan.shm_size_mib,
                            req.shm_path.display()
                        );
                        for warning in &plan.warnings {
                            println!("  warning: {warning}");
                        }
                        if !execute {
                            println!(
                                "dry run: nothing was created (pass --execute to create the \
                                 shared file; existing paths are refused)"
                            );
                            return ExitCode::SUCCESS;
                        }
                        match prepare_shm_file(&req) {
                            Ok(prepared) => {
                                println!(
                                    "created {} ({} bytes); no client spawned, no tmpfiles.d \
                                     entry installed",
                                    prepared.path.display(),
                                    prepared.size_bytes
                                );
                                ExitCode::SUCCESS
                            }
                            Err(errors) => {
                                for e in &errors {
                                    eprintln!("refused: {e}");
                                }
                                ExitCode::from(1)
                            }
                        }
                    }
                    Err(errors) => {
                        for e in &errors {
                            eprintln!("refused: {e}");
                        }
                        ExitCode::from(1)
                    }
                };
            }
            match plan_looking_glass(&req) {
                Ok(plan) => {
                    println!(
                        "looking-glass plan: {}x{} @ {} Hz, shm {} MiB at {}",
                        req.width,
                        req.height,
                        req.refresh_hz,
                        plan.shm_size_mib,
                        req.shm_path.display()
                    );
                    println!("qemu fragments: {}", plan.qemu_fragments.join(" "));
                    println!("tmpfiles.d: {}", plan.tmpfiles_line);
                    println!("client.ini:\n{}", plan.client_ini.trim_end());
                    match client_present_in(&req.client_binary, &roots.path_dirs) {
                        Some(p) => println!("client: {} (present, not spawned)", p.display()),
                        None => println!(
                            "client: {} not found on PATH (honest: install it before use)",
                            req.client_binary
                        ),
                    }
                    for step in &plan.steps {
                        println!("  step: {step}");
                    }
                    for warning in &plan.warnings {
                        println!("  warning: {warning}");
                    }
                    println!("dry run: nothing was created or spawned");
                    ExitCode::SUCCESS
                }
                Err(errors) => {
                    for e in &errors {
                        eprintln!("refused: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Some("tpm") => {
            // Guarded swtpm supervisor: plan prints the exact
            // argv; serve spawns only on explicit --execute,
            // holds the socket for --timeout-secs, then stops
            // cleanly (state dir kept — it is the TPM identity).
            let serve = match args.get(1).map(String::as_str) {
                Some("plan") => false,
                Some("serve") => true,
                _ => return usage(),
            };
            let mut socket: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut binary: Option<PathBuf> = None;
            let mut timeout_secs: Option<u64> = None;
            let mut execute = false;
            let mut i = 2;
            while i < args.len() {
                let slot = match args[i].as_str() {
                    "--socket" => &mut socket,
                    "--state-dir" => &mut state_dir,
                    "--swtpm" => &mut binary,
                    "--execute" => {
                        if execute {
                            eprintln!("repeated --execute");
                            return usage();
                        }
                        execute = true;
                        i += 1;
                        continue;
                    }
                    "--timeout-secs" => match args.get(i + 1) {
                        Some(v) if timeout_secs.is_none() => {
                            match v.parse::<u64>() {
                                Ok(n) if n <= 3600 => timeout_secs = Some(n),
                                _ => return usage(),
                            }
                            i += 2;
                            continue;
                        }
                        _ => return usage(),
                    },
                    other => {
                        eprintln!("unknown argument {other}");
                        return usage();
                    }
                };
                match args.get(i + 1) {
                    Some(v) if !v.starts_with("--") && slot.is_none() => {
                        *slot = Some(PathBuf::from(v));
                        i += 2;
                    }
                    _ => return usage(),
                }
            }
            let (Some(socket), Some(state_dir)) = (socket, state_dir) else {
                return usage();
            };
            if !serve && (execute || timeout_secs.is_some()) {
                eprintln!("tpm plan is dry-run only; use tpm serve --execute");
                return usage();
            }
            let spec = match plan_swtpm(&socket, &state_dir) {
                Ok(spec) => spec,
                Err(e) => {
                    eprintln!("refused: {e}");
                    return ExitCode::from(1);
                }
            };
            let binary = match binary {
                Some(path) => Some(path),
                None => detect_swtpm(&roots.path_dirs),
            };
            print_swtpm_plan(&spec, binary.as_deref());
            if !serve {
                return ExitCode::SUCCESS;
            }
            if !execute {
                println!("dry run: nothing spawned (pass --execute to serve)");
                return ExitCode::SUCCESS;
            }
            let Some(binary) = binary else {
                eprintln!("unavailable: swtpm not found on PATH; nothing spawned");
                return ExitCode::from(1);
            };
            execute_swtpm_serve(
                &spec,
                &binary,
                Duration::from_secs(timeout_secs.unwrap_or(30)),
            )
        }
        Some("vfio") => {
            // Probing/planning read sysfs only. Prepare/restore
            // execute steps only on explicit --execute, through
            // the shape-re-validating executor.
            let mut sysfs_root = PathBuf::from("/sys");
            let mut sysfs_root_seen = false;
            let mut request = PassthroughRequest::default();
            let mut execute = false;
            let mut state_file: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--sysfs-root" => match args.get(i + 1).filter(|v| !v.starts_with("--")) {
                        Some(v) if !sysfs_root_seen => {
                            sysfs_root_seen = true;
                            sysfs_root = PathBuf::from(v);
                            i += 2;
                        }
                        _ => return usage(),
                    },
                    "--primary" => match args.get(i + 1).map(|v| PciAddress::parse(v)) {
                        Some(Ok(addr)) if request.primary_gpu.is_none() => {
                            request.primary_gpu = Some(addr);
                            i += 2;
                        }
                        _ => return usage(),
                    },
                    "--romfile" => match args.get(i + 1).and_then(|v| v.split_once('=')) {
                        Some((addr, file)) => match PciAddress::parse(addr) {
                            Ok(addr) if !request.romfiles.contains_key(&addr) => {
                                request.romfiles.insert(addr, PathBuf::from(file));
                                i += 2;
                            }
                            _ => return usage(),
                        },
                        None => return usage(),
                    },
                    "--execute" => {
                        if execute {
                            eprintln!("repeated --execute");
                            return usage();
                        }
                        execute = true;
                        i += 1;
                    }
                    "--state" => match args.get(i + 1) {
                        Some(v) if !v.starts_with("--") && state_file.is_none() => {
                            state_file = Some(PathBuf::from(v));
                            i += 2;
                        }
                        _ => return usage(),
                    },
                    other if other.starts_with("--") => {
                        eprintln!("unknown flag {other}");
                        return usage();
                    }
                    other => match PciAddress::parse(other) {
                        Ok(addr) if !request.devices.contains(&addr) => {
                            request.devices.push(addr);
                            i += 1;
                        }
                        Ok(_) => {
                            eprintln!("device {other} given twice");
                            return usage();
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            return ExitCode::from(1);
                        }
                    },
                }
            }
            let groups = match probe_iommu_groups_checked(&sysfs_root) {
                Ok(groups) => groups,
                Err(e) => {
                    eprintln!("refused: IOMMU probe incomplete: {e}");
                    return ExitCode::from(1);
                }
            };
            match args.get(1).map(String::as_str) {
                Some("groups")
                    if execute
                        || state_file.is_some()
                        || !request.devices.is_empty()
                        || request.primary_gpu.is_some()
                        || !request.romfiles.is_empty() =>
                {
                    usage()
                }
                Some("groups") => {
                    if groups.is_empty() {
                        println!(
                            "no IOMMU groups under {} (IOMMU off or unsupported)",
                            sysfs_root.display()
                        );
                        return ExitCode::from(1);
                    }
                    for group in &groups {
                        println!("group {}:", group.id);
                        for device in &group.devices {
                            println!(
                                "  {}{}",
                                device.describe(),
                                if device.boot_vga { " boot-vga" } else { "" }
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Some("plan") if execute || state_file.is_some() => usage(),
                Some("plan") => match plan_passthrough(&request, &groups) {
                    Ok(plan) => {
                        for device in &plan.devices {
                            println!("device: {}", device.describe());
                        }
                        println!("qemu args: {}", plan.qemu_args.join(" "));
                        for step in &plan.prepare_steps {
                            println!("prepare: {}", step.describe());
                        }
                        for step in &plan.restore_steps {
                            println!("restore: {}", step.describe());
                        }
                        for w in &plan.warnings {
                            println!("warning: {w}");
                        }
                        println!("dry run: nothing was unbound, written, or executed");
                        ExitCode::SUCCESS
                    }
                    Err(errors) => {
                        for e in &errors {
                            eprintln!("refused: {e}");
                        }
                        ExitCode::from(1)
                    }
                },
                Some("prepare") => {
                    let Some(state) = state_file else {
                        eprintln!("vfio prepare requires --state FILE (original-driver record)");
                        return usage();
                    };
                    match plan_passthrough(&request, &groups) {
                        Ok(plan) => {
                            for step in &plan.prepare_steps {
                                println!("prepare: {}", step.describe());
                            }
                            for w in &plan.warnings {
                                println!("warning: {w}");
                            }
                            if !execute {
                                println!(
                                    "dry run: would record {} device(s) in {} and execute the steps above; nothing was unbound, written, or executed",
                                    plan.recorded_drivers.len(),
                                    state.display()
                                );
                                return ExitCode::SUCCESS;
                            }
                            if plan.recorded_drivers.is_empty() {
                                println!("nothing to prepare: every device is already on vfio-pci");
                                return ExitCode::SUCCESS;
                            }
                            // Record originals before touching sysfs;
                            // an existing record is never clobbered.
                            if let Err(e) = save_prepared_state(&state, &plan.recorded_drivers) {
                                eprintln!("refused: cannot write state {}: {e}", state.display());
                                return ExitCode::from(1);
                            }
                            match execute_vfio_steps(
                                &plan.prepare_steps,
                                &sysfs_root,
                                &roots.path_dirs,
                            ) {
                                Ok(report) => {
                                    for done in &report.completed {
                                        println!("done: {done}");
                                    }
                                    println!(
                                        "prepared; restore with: vfio restore --state {} --execute",
                                        state.display()
                                    );
                                    ExitCode::SUCCESS
                                }
                                Err(err) => {
                                    eprintln!("prepare failed: {}", err.message);
                                    for done in &err.completed {
                                        eprintln!("completed before failure: {done}");
                                    }
                                    // Best-effort rollback to the
                                    // recorded original drivers; the
                                    // state file stays either way so
                                    // restore can be retried.
                                    match execute_vfio_steps(
                                        &plan.restore_steps,
                                        &sysfs_root,
                                        &roots.path_dirs,
                                    ) {
                                        Ok(_) => eprintln!(
                                            "rollback to original drivers completed; state kept at {}",
                                            state.display()
                                        ),
                                        Err(rb) => eprintln!(
                                            "rollback also failed: {}; state kept at {} for manual restore",
                                            rb.message,
                                            state.display()
                                        ),
                                    }
                                    ExitCode::from(1)
                                }
                            }
                        }
                        Err(errors) => {
                            for e in &errors {
                                eprintln!("refused: {e}");
                            }
                            ExitCode::from(1)
                        }
                    }
                }
                Some("restore") => {
                    if !request.devices.is_empty()
                        || request.primary_gpu.is_some()
                        || !request.romfiles.is_empty()
                    {
                        eprintln!("vfio restore takes its devices from --state, not arguments");
                        return usage();
                    }
                    let Some(state) = state_file else {
                        eprintln!("vfio restore requires --state FILE");
                        return usage();
                    };
                    match load_prepared_state_with_identity(&state) {
                        Ok((recorded, state_identity)) => {
                            let steps = match restore_steps_for_checked(&recorded) {
                                Ok(steps) => steps,
                                Err(e) => {
                                    eprintln!("refused: recorded VFIO state invalid: {e}");
                                    return ExitCode::from(1);
                                }
                            };
                            for step in &steps {
                                println!("restore: {}", step.describe());
                            }
                            if !execute {
                                println!("dry run: nothing was unbound, written, or executed");
                                return ExitCode::SUCCESS;
                            }
                            match execute_vfio_steps(&steps, &sysfs_root, &roots.path_dirs) {
                                Ok(report) => {
                                    for done in &report.completed {
                                        println!("done: {done}");
                                    }
                                    // Only the inode read at load: a foreign file
                                    // swapped onto the state path during the
                                    // restore is left exactly as found.
                                    match remove_prepared_state_if_unchanged(&state, state_identity) {
                                        Ok(true) => {
                                            println!("restored; state {} removed", state.display())
                                        }
                                        Ok(false) => println!(
                                            "restored; state {} changed during restore and was left in place",
                                            state.display()
                                        ),
                                        Err(e) => println!(
                                            "restored; could not remove state {}: {e}",
                                            state.display()
                                        ),
                                    }
                                    ExitCode::SUCCESS
                                }
                                Err(err) => {
                                    eprintln!("restore failed: {}", err.message);
                                    for done in &err.completed {
                                        eprintln!("completed before failure: {done}");
                                    }
                                    eprintln!("state kept at {} for retry", state.display());
                                    ExitCode::from(1)
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("refused: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                _ => usage(),
            }
        }
        _ => usage(),
    }
}
