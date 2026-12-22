//! Crabby Compatibility: Proton/Wine launcher *detection* and
//! dry-run planning, an execution harness that can run a validated
//! plan on explicit request (dry-run by default), prefix
//! lifecycle/profile/association management, runtime version-probe
//! plans, a seamless-VM design subset with image/snapshot model,
//! and opt-in failure learning. Pure std, no dependencies.
//!
//! Honesty rules (same as the rest of Crabby):
//! - Detection and inspection really probe the filesystem
//!   (injectable roots, so it is testable against fixture trees)
//!   and only report runtimes, prefixes, and images whose files
//!   actually exist on disk, with structural checks (PE header,
//!   qcow2 header, prefix markers) instead of trusting names.
//! - Launch, VM, snapshot, and prefix create/delete support
//!   produce *plans* (argv + env + warnings). The `exec` harness
//!   is the one place a plan can become a process: dry-run by
//!   default, re-validated at spawn time, argv-only (never a
//!   shell), timeout + bounded capture, absent tool = honest
//!   `Unavailable`. No recursive delete exists here. Writes
//!   outside the crate's own text stores are
//!   `association::install_association` (caller-supplied config
//!   directory) and, on explicit Execute only, creating the
//!   plan's Wine prefix directory.
//! - Failure learning is local, bounded, opt-in, and explainable:
//!   a fresh store records nothing until consent is granted, and
//!   recommendations cite the recorded counts. No telemetry leaves
//!   the machine.

pub mod association;
pub mod clipboard_bridge;
pub mod daemon;
pub mod detection;
pub mod drag_drop;
pub mod exec;
pub mod file_transfer;
pub mod gaming;
pub mod gaming_status;
pub mod guest_agent;
pub mod guest_agent_client;
pub mod guest_agent_daemon;
pub mod guest_serve_status;
pub mod guest_transport;
pub mod hyprland_window_control;
pub mod image_status;
pub mod launch;
pub mod learn_status;
pub mod learning;
pub mod lifecycle;
pub mod lifecycle_status;
pub mod looking_glass;
pub mod media;
pub(crate) mod png_inflate;
pub mod prefix;
pub mod prefix_status;
pub mod probe;
pub mod profile;
pub mod profile_status;
pub mod qmp;
pub mod qmp_transport;
pub mod spice;
pub mod spice_client;
pub mod swtpm;
mod textfmt;
pub mod vfio;
pub mod virtio_serial;
pub mod vm;
pub mod vm_resources;
pub mod vmimage;
pub mod vmstore;
pub mod wayland_clipboard;
pub mod wayland_enum;
pub mod wayland_window_control;
pub mod window_feed;
pub mod x11_clipboard;
pub mod x11_enum;
pub mod x11_window_control;

pub mod prefix_drive;
pub mod prefix_run;
pub mod profile_copy;
pub mod vm_clone;
pub mod vm_disk;
pub mod vm_firmware;
pub mod vm_network;
pub mod vm_shared;
pub mod vm_status;
pub mod vm_vfio;

pub use association::{
    association_status, decide_open, install_association, parse_lnk_target, uninstall_association,
    unpatch_mimeapps, AssociationStatus, AssociationTable, Handler, OpenDecision,
};
pub use daemon::{parse_daemon_argv, DaemonSpec, DaemonSupervisor};
pub use detection::{
    classify_windows_binary, detect_runtimes, parse_version_key, BinaryKind, PeArch, ProbeRoots,
    RuntimeInstall, RuntimeKind, RuntimeSource,
};
pub use exec::{
    decide_route, execute, host_elf_arch, plan_native_launch, plan_qemu_user_launch,
    plan_tool_version_probe, plan_version_probe_exec, plan_vm_launch, plan_wine_launch, probe_tool,
    probe_tools, render_posix_command_line, render_windows_command_line, shell_escape_posix,
    sniff_bytes, sniff_file, windows_escape_arg, CommandPlan, ElfArch, ExecError, ExecMode,
    ExecOutcome, PlanKind, Route, RouteDecision, Sniffed, ToolAvailability, ToolKind, ToolProbe,
};
pub use gaming::{
    expand_prefix_path, gaming_import_to_store, gaming_profile_to_settings,
    load_profile_store_for_merge, merge_import_into_store, parse_gaming_compat,
    save_merged_profile_store, GamingCompatImport, GamingCompatProfile, GamingGameAssignment,
    GamingRuntime, GamingStoreMerge, GamingSync, MAX_PROFILE_STORE_BYTES,
};
pub use guest_agent::{
    decode_frame, decode_stream, encode_message, AgentMessage, AgentSession, ClipboardFormat,
    SessionState, MAX_STREAM_MESSAGES,
};
pub use guest_agent_client::{
    run_client, ClientReport, ClientSession, MAX_INBOUND_CLIPBOARD_BYTES, MAX_RECEIVED_MESSAGES,
};
pub use guest_agent_daemon::{
    diff_windows, offered_caps, parse_windows_feed, probe_environment, run_guest_agent,
    DisplayKind, EndReason, GuestAgentConfig, GuestAgentReport, GuestEnvironment, GuestWindow,
    DEFAULT_DEVICE_PATH, DEFAULT_HANDSHAKE_TIMEOUT, MAX_QUEUED_INBOUND_MESSAGES, VIRTIO_PORT_NAME,
};
pub use guest_transport::{
    serve_session, serve_session_sequence_with_window_control,
    serve_session_with_files_and_window_control, ServeWindowControlOptions, TransportReport,
    WindowControlRequest, DEFAULT_MAX_MESSAGES, MAX_WINDOW_CONTROL_REQUESTS,
};
pub use image_status::{assess_image, ImageSnapshotStatus, ImageStatus};
pub use launch::{
    build_launch_plan, CheckStatus, DesktopSpec, LaunchPlan, LaunchRequest, PlanCheck, PlanError,
    RuntimeChoice,
};
pub use learn_status::{
    assess_learn_status, escape_stored_text, LearnStatus, ProgramStatus, RuntimeHistory,
    STALE_AFTER_DAYS,
};
pub use learning::{
    classify_failure, load_store_file, program_key, save_store_file, FailureKind, FailureRecord,
    FailureStore, LearningConsent, Recommendation, Suggestion, MAX_EXCLUDED_PROGRAMS,
    MAX_SIGNATURE_LEN, MAX_STORE_BYTES, MAX_SUCCESS_ENTRIES,
};
pub use lifecycle::{
    load_ledger_file, observed_state, save_ledger_file, LifecycleLedger, LifecycleState,
    PrefixLifecycle, ReconcileReport, MAX_LEDGER_BYTES,
};
pub use looking_glass::{
    client_present_in, config_contents, plan_client_spawn, plan_looking_glass, prepare_shm_file,
    shm_size_mib, spawn_client, write_looking_glass_config, ClientOutcome, ClientSpawnPlan,
    LookingGlassPlan, LookingGlassRequest, PreparedShm, WrittenConfig,
};
pub use media::{inspect_iso, IsoEntry, IsoInspection};
pub use prefix::{
    execute_add_drive_mapping, execute_create_prefix, execute_delete_prefix,
    execute_remove_drive_mapping, inspect_prefix, load_registry_file, plan_add_drive_mapping,
    plan_create_prefix, plan_delete_prefix, plan_remove_drive_mapping, register_prefix_path,
    save_registry_file, DriveMapping, DriveMappingReport, ManagedPrefix, PrefixArch,
    PrefixCreateReport, PrefixDeleteReport, PrefixHealth, PrefixInspection, PrefixKind, PrefixPlan,
    PrefixRegistry, MAX_REGISTERED_PREFIXES,
};
pub use probe::{
    apply_probed_version, parse_version_output, plan_version_probe, read_proton_version_file,
    reconcile_version, ProbeUnavailable, ProbedVersion, VersionProbePlan, VersionReconcile,
};
pub use profile::{
    apply_store, apply_to_request, profile_templates, AppProfile, CompatSettings, DllMode,
    DllOverride, ProfileMatch, ProfileRuntime, ProfileStore, ResolvedProfile, WindowsVersion,
    MAX_PROFILES,
};
pub use profile_copy::{plan_profile_copy, render_profile_copy_plan, ProfileCopyPlan};
pub use qmp::{
    parse_json, parse_message, parse_outbound, Json, PasswordProtocol, QmpCommand, QmpMessage,
    QmpSession, MAX_QMP_DEPTH, MAX_QMP_LINE_BYTES, MAX_QMP_PENDING,
};
#[cfg(unix)]
pub use qmp_transport::qmp_exchange;
pub use qmp_transport::{qmp_exec_unix, render_json, QmpOutcome, MAX_QMP_MESSAGES};
pub use spice::{plan_spice, SpiceDisplay, SpiceListen, SpicePlan, SpiceRequest};
pub use swtpm::{detect_swtpm, parse_swtpm_argv, plan_swtpm, SwtpmSpec, SwtpmSupervisor};
pub use textfmt::{
    esc_display, open_regular_file, open_store_file, read_bounded_text, read_head_bytes,
    MAX_TEXT_INPUT_BYTES,
};
pub use vfio::{
    execute_vfio_steps, load_prepared_state, load_prepared_state_with_identity,
    parse_prepared_state, plan_passthrough, probe_iommu_groups, probe_iommu_groups_checked,
    remove_prepared_state_if_unchanged, render_prepared_state, restore_steps_for,
    restore_steps_for_checked, save_prepared_state, IommuGroup, PassthroughPlan,
    PassthroughRequest, PciAddress, PciDevice, PreparedStateIdentity, VfioExecError,
    VfioExecReport, VfioStep,
};
pub use virtio_serial::{
    plan_virtio_serial, VirtioSerialPlan, VirtioSerialRequest, GUEST_AGENT_PORT_NAME,
};
pub use vm::{
    build_vm_plan, build_vm_plan_with_iommu, detect_qemu, detect_virtiofsd, hypervisor_caps,
    preferred_hypervisor, qemu_bound_socket_problems, snapshot_plan_allowed, validate_vm_spec,
    virtiofs_socket_path, ClipboardPolicy, FirmwareSpec, GuestOs, GuestWindowState, HostCaps,
    HostOs, HypervisorAvailability, HypervisorCap, HypervisorKind, LookingGlassVm, SeamlessVmSpec,
    SharedFolder, SharedFolderBackend, SnapshotPolicy, VmPlan, VmState,
};
pub use vm_clone::{plan_vm_clone, render_vm_clone, VmClonePlan};
pub use vm_resources::{
    assess_resources, parse_meminfo, probe_host_resources, render_resource_plan,
    render_resource_status, Fit, HostResources, KvmState, ResourceAssessment,
};
pub use vm_status::{probe_vm_status, SeamReport, SeamState, VmStatusReport};
pub use vmimage::{
    execute_image_plan, image_command_plan, inspect_image, load_image_registry_file,
    parse_image_size, parse_qcow2_header, parse_qemu_snapshot_list, plan_clone_image,
    plan_create_image, plan_resize_image, plan_snapshot_create, plan_snapshot_delete,
    plan_snapshot_revert, reconcile_internal_snapshots, register_image_path,
    save_image_registry_file, valid_snapshot_name, validate_backing_chain,
    validate_backing_chain_detailed, ImageFormat, ImageInspection, ImagePlan, ParsedSnapshot,
    Snapshot, SnapshotKind, SnapshotReconcileReport, VmImage, VmImageRegistry,
};
pub use vmstore::{
    load_vm_registry_file, save_vm_registry_file, VmRegistry, MAX_REGISTERED_VMS,
    MAX_SHARED_FOLDERS_PER_VM, MAX_VM_REGISTRY_BYTES,
};
