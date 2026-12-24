//! Managed shared-folder surface for a registered VM: the core
//! model behind `vm shared` (plan / status), bridging the spec's
//! [`SharedFolder`] list to what an operator needs to see before
//! a launch.
//!
//! A spec already plans the QEMU side (9p `-virtfs` fragments, or
//! a `vhost-user-fs-pci` device plus a planned `virtiofsd` daemon
//! argv per virtiofs folder; see [`crate::vm::build_vm_plan`])
//! and `vm-run --execute` already spawns those daemons from
//! `plan.daemons` under the guarded supervisor in
//! [`crate::daemon`]. What was missing is the registry-facing
//! view: for each folder in a managed spec, is the host directory
//! actually there and shareable, is a virtiofs daemon socket
//! listening yet, and what exactly would be spawned / mounted.
//! That is all this module does — it spawns nothing, connects to
//! nothing, and writes nothing.
//!
//! Probes are metadata-only and never follow symlinks
//! (`symlink_metadata` throughout): a host path that is itself a
//! symlink is refused rather than silently sharing its target,
//! and a socket path that is a symlink or a regular file is
//! refused rather than trusted as a daemon endpoint. A present
//! socket file is reported as [`FolderState::Ready`] on metadata
//! alone; nothing here connects to it, so a stale socket left by
//! a dead daemon would still read ready — the supervisor's
//! spawn-time refusal of an existing socket path is the guard
//! that catches that case at launch.
//!
//! Honest limit: evidence is fixture directories and a fixture
//! Unix socket in unit tests. No real `virtiofsd` has been
//! spawned through this surface and no live guest mount (9p or
//! virtiofs) has been verified; that needs a Linux host with
//! QEMU + virtiofsd and a booted guest.

use crate::exec::shell_escape_posix;
use crate::vm::{virtiofs_socket_path, SeamlessVmSpec, SharedFolder, SharedFolderBackend};
use std::path::PathBuf;

/// The managed VM spec type this surface reads (the registry's
/// [`SeamlessVmSpec`]).
pub type VmSpec = SeamlessVmSpec;

/// Readiness of one shared folder, from metadata probes only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderState {
    /// Host directory present (a plain directory, not a symlink)
    /// and, for virtiofs, a socket file present at the daemon
    /// socket path. For 9p the host directory alone decides:
    /// QEMU serves 9p built-in, so there is no daemon to wait on.
    Ready,
    /// Host path does not exist (or cannot be stat'ed).
    HostMissing,
    /// Host path exists but is not a directory.
    HostNotDirectory,
    /// Host path is a symlink; refused instead of following it
    /// to whatever it points at.
    HostSymlinkRefused,
    /// Virtiofs host directory is fine but no daemon socket
    /// exists yet (daemon not started, or already stopped).
    SocketAbsent,
    /// Something sits at the virtiofs socket path but it is a
    /// symlink or not a socket; refused instead of trusted.
    SocketRefused,
    /// Refused before probing: an invalid mount tag, or the
    /// host path could not be stat'ed for a reason other than
    /// absence (`ENOTDIR` through a file component, `EACCES`,
    /// ...) — never masked as merely missing.
    HostRefused,
    /// The same mount tag appears on more than one folder:
    /// spec validation rejects that outright, and for virtiofs
    /// both folders would derive one daemon socket path.
    /// Neither folder is ready under a duplicated tag.
    DuplicateTagRefused,
}

impl FolderState {
    /// Stable machine-readable label for CLI/status output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::HostMissing => "host-missing",
            Self::HostNotDirectory => "host-not-directory",
            Self::HostSymlinkRefused => "host-symlink-refused",
            Self::SocketAbsent => "socket-absent",
            Self::SocketRefused => "socket-refused",
            Self::HostRefused => "host-refused",
            Self::DuplicateTagRefused => "duplicate-tag-refused",
        }
    }
}

/// One shared folder's probed status. `socket` is the daemon
/// socket path for virtiofs folders (whether or not it exists
/// yet, and whether or not the host side is healthy) and `None`
/// for 9p folders, which have no daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderStatus {
    pub tag: String,
    pub backend: SharedFolderBackend,
    pub read_only: bool,
    pub host_path: PathBuf,
    pub socket: Option<PathBuf>,
    pub state: FolderState,
}

/// Mount-tag shape this surface trusts: `[A-Za-z0-9._-]+`,
/// never leading with `.` or `-` (no `.`/`..` traversal, no
/// option-looking tag), at most 64 chars. The tag becomes a
/// socket filename and a guest mount argument, so anything
/// else is refused before either is derived from it.
fn valid_shared_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && !tag.starts_with(['.', '-'])
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Escape a stored tag/path for rendered output: control
/// characters (including ESC), DEL, and bidi overrides
/// (U+202A..U+202E, U+2066..U+2069, U+200E/U+200F) become
/// `\u{...}` so they cannot inject terminal escapes, extra
/// lines, or visually reordered text. Backslash doubles so
/// escapes stay unambiguous.
fn render_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_control()
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{feff}')
        {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Host-side probe shared by both backends. Returns the refusal
/// state, or `None` when the host path is a plain directory.
/// Never follows symlinks: a symlinked host path is refused even
/// when its target is perfectly good directory, because the
/// share would expose the target, not the spelled path. The
/// same holds for a symlinked *parent* component. A stat error
/// other than not-found (`ENOTDIR`, `EACCES`, ...) is
/// [`FolderState::HostRefused`], never masked as missing.
fn host_problem(folder: &SharedFolder) -> Option<FolderState> {
    if !valid_shared_tag(&folder.tag) {
        return Some(FolderState::HostRefused);
    }
    // Symlinked parent components: the share would expose the
    // link target's subtree. macOS canonical /tmp, /var, /etc
    // links to /private/* are exempt, matching the socket
    // guards elsewhere in the crate.
    if let Some(parent) = folder.host_path.parent() {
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
                        return Some(FolderState::HostSymlinkRefused);
                    }
                }
                Ok(meta) if !meta.is_dir() => {
                    return Some(FolderState::HostRefused);
                }
                _ => {}
            }
        }
    }
    match std::fs::symlink_metadata(&folder.host_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(FolderState::HostMissing),
        Err(_) => Some(FolderState::HostRefused),
        Ok(meta) if meta.file_type().is_symlink() => Some(FolderState::HostSymlinkRefused),
        Ok(meta) if !meta.is_dir() => Some(FolderState::HostNotDirectory),
        Ok(_) => None,
    }
}

/// Socket-side probe for a virtiofs folder whose host side is
/// already known good. Metadata only; never connects.
fn socket_state(socket: &PathBuf) -> FolderState {
    match std::fs::symlink_metadata(socket) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FolderState::SocketAbsent,
        Err(_) => FolderState::SocketRefused,
        Ok(meta) if meta.file_type().is_symlink() => FolderState::SocketRefused,
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if meta.file_type().is_socket() {
                    FolderState::Ready
                } else {
                    FolderState::SocketRefused
                }
            }
            #[cfg(not(unix))]
            {
                // virtiofsd is a Linux daemon; off Unix there is
                // no socket file type to trust, so a present path
                // is refused rather than assumed listening.
                let _ = meta;
                FolderState::SocketRefused
            }
        }
    }
}

/// Probe every shared folder in `spec`, in spec order.
/// Host problems take precedence over socket state: a virtiofs
/// folder whose host directory is missing reports
/// [`FolderState::HostMissing`] even if a socket also happens to
/// be absent (or present).
pub fn folder_statuses(spec: &VmSpec) -> Vec<FolderStatus> {
    spec.shared_folders
        .iter()
        .map(|folder| {
            let duplicated = spec
                .shared_folders
                .iter()
                .filter(|other| other.tag == folder.tag)
                .count()
                > 1;
            let socket = match folder.backend {
                // Never derive a socket path from an invalid tag:
                // `../x` would escape the socket directory.
                SharedFolderBackend::Virtiofs if valid_shared_tag(&folder.tag) && !duplicated => {
                    Some(virtiofs_socket_path(&folder.tag))
                }
                _ => None,
            };
            let state = if duplicated {
                FolderState::DuplicateTagRefused
            } else {
                match host_problem(folder) {
                    Some(problem) => problem,
                    None => match &socket {
                        Some(socket) => socket_state(socket),
                        None => FolderState::Ready,
                    },
                }
            };
            FolderStatus {
                tag: folder.tag.clone(),
                backend: folder.backend,
                read_only: folder.read_only,
                host_path: folder.host_path.clone(),
                socket,
                state,
            }
        })
        .collect()
}

/// The exact `virtiofsd` argv for one virtiofs folder, in the
/// shape [`crate::vm::build_vm_plan`] plans into
/// `VmPlan::daemons` and [`crate::daemon::parse_daemon_argv`]
/// accepts: bare `virtiofsd`, `--socket-path=`, `--shared-dir=`,
/// `--cache=auto`, plus `--readonly` for read-only folders.
fn daemon_argv(folder: &SharedFolder) -> Vec<String> {
    let socket = virtiofs_socket_path(&folder.tag);
    let mut argv = vec![
        "virtiofsd".to_string(),
        format!("--socket-path={}", socket.display()),
        format!("--shared-dir={}", folder.host_path.display()),
        "--cache=auto".to_string(),
    ];
    if folder.read_only {
        argv.push("--readonly".into());
    }
    argv
}

/// One daemon argv per virtiofs folder, in spec order; empty for
/// a 9p-only (or folder-less) spec, since QEMU serves 9p
/// built-in with no daemon. This is a plan, not a spawn:
/// `vm-run --execute` is what starts these, via the guarded
/// supervisor, before QEMU.
pub fn daemon_argvs(spec: &VmSpec) -> Vec<Vec<String>> {
    spec.shared_folders
        .iter()
        .filter(|folder| {
            folder.backend == SharedFolderBackend::Virtiofs
                && valid_shared_tag(&folder.tag)
                // A duplicated tag derives one socket path for
                // two daemons; emit neither argv.
                && spec
                    .shared_folders
                    .iter()
                    .filter(|other| other.tag == folder.tag)
                    .count()
                    == 1
        })
        .map(daemon_argv)
        .collect()
}

fn access_label(read_only: bool) -> &'static str {
    if read_only {
        "ro"
    } else {
        "rw"
    }
}

/// Guest-side mount hint for one folder. `<mountpoint>` is left
/// for the operator: Crabby does not choose guest paths.
fn mount_hint(folder: &SharedFolder) -> String {
    // Shell-escape the tag (then render-escape the result) so a
    // stored tag with `;`/`$(...)`/ESC cannot inject into the
    // printed guest command or the terminal.
    let tag = render_escape(&shell_escape_posix(&folder.tag));
    match folder.backend {
        SharedFolderBackend::NineP => {
            format!("mount -t 9p -o trans=virtio {tag} <mountpoint>")
        }
        SharedFolderBackend::Virtiofs => {
            format!("mount -t virtiofs {tag} <mountpoint>")
        }
    }
}

/// Render the shared-folder plan for `spec`: one block per
/// folder (tag, backend, ro/rw, host path; socket + daemon argv
/// for virtiofs, the built-in note for 9p; guest mount hint),
/// then the bring-up note. Exactly one trailing newline, no
/// trailing spaces.
pub fn render_plan(spec: &VmSpec) -> String {
    let mut out = format!("shared folders: {}\n", spec.shared_folders.len());
    if spec.shared_folders.is_empty() {
        out.push_str("no shared folders planned\n");
    }
    for folder in &spec.shared_folders {
        out.push_str(&format!(
            "{} {} {} host={}\n",
            render_escape(&folder.tag),
            folder.backend.label(),
            access_label(folder.read_only),
            render_escape(&folder.host_path.display().to_string())
        ));
        match folder.backend {
            SharedFolderBackend::NineP => {
                out.push_str("  daemon: none (QEMU serves 9p built-in, no daemon)\n");
            }
            SharedFolderBackend::Virtiofs if !valid_shared_tag(&folder.tag) => {
                out.push_str("  daemon: refused (invalid shared-folder tag)\n");
            }
            SharedFolderBackend::Virtiofs => {
                let socket = virtiofs_socket_path(&folder.tag);
                out.push_str(&format!(
                    "  socket: {}\n",
                    render_escape(&socket.display().to_string())
                ));
                // Printed command: shell-escape every argv word.
                let daemon = daemon_argv(folder)
                    .iter()
                    .map(|arg| render_escape(&shell_escape_posix(arg)))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!("  daemon: {daemon}\n"));
            }
        }
        out.push_str(&format!("  guest mount: {}\n", mount_hint(folder)));
    }
    out.push_str(
        "note: virtiofs daemons must be listening on their sockets before QEMU \
         starts; vm-run --execute already spawns them from the plan \
         (plan.daemons) and stops them when QEMU exits\n",
    );
    out
}

/// Render probed statuses: one line per folder (tag, backend,
/// state label, ro/rw, host path, socket when the backend has
/// one) plus a summary counts line. Exactly one trailing
/// newline, no trailing spaces.
pub fn render_status(statuses: &[FolderStatus]) -> String {
    let mut out = String::new();
    for status in statuses {
        out.push_str(&format!(
            "{} {} {} {} host={}",
            render_escape(&status.tag),
            status.backend.label(),
            status.state.label(),
            access_label(status.read_only),
            render_escape(&status.host_path.display().to_string())
        ));
        if let Some(socket) = &status.socket {
            out.push_str(&format!(
                " socket={}",
                render_escape(&socket.display().to_string())
            ));
        }
        out.push('\n');
    }
    let ready = statuses
        .iter()
        .filter(|status| status.state == FolderState::Ready)
        .count();
    out.push_str(&format!(
        "summary: {} folders, {} ready, {} not ready\n",
        statuses.len(),
        ready,
        statuses.len() - ready
    ));
    out
}

/// True only when there is at least one folder and every folder
/// probed [`FolderState::Ready`]. An empty status list is not
/// "all ready" — there is nothing to share.
pub fn all_ready(statuses: &[FolderStatus]) -> bool {
    !statuses.is_empty()
        && statuses
            .iter()
            .all(|status| status.state == FolderState::Ready)
        // One tag twice is never all-ready, even in a
        // hand-built status list that skipped folder_statuses.
        && statuses.iter().enumerate().all(|(i, status)| {
            !statuses[..i].iter().any(|earlier| earlier.tag == status.tag)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::GuestOs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Unique fixture directory under the system temp dir,
    /// removed on drop along with any daemon-socket paths the
    /// test registered (those live at the fixed
    /// `virtiofs_socket_path` location, outside the fixture).
    struct Fixture {
        dir: PathBuf,
        sockets: Vec<PathBuf>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            // Short prefix: macOS SUN_LEN is 104, temp prefix ~49.
            let dir =
                std::env::temp_dir().join(format!("cb-vmsh-{}-{name}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                dir,
                sockets: Vec::new(),
            }
        }

        /// A tag unique to this process/test, so the fixed
        /// `/tmp/crabbyfiles-virtiofs-<tag>.sock` path cannot
        /// collide with a real daemon or a parallel test. Any
        /// stale file at that path is cleared up front and the
        /// path is removed again on drop.
        fn unique_tag(&mut self) -> String {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let tag = format!("vmsh{}-{n}", std::process::id());
            let socket = virtiofs_socket_path(&tag);
            let _ = std::fs::remove_file(&socket);
            self.sockets.push(socket);
            tag
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for socket in &self.sockets {
                let _ = std::fs::remove_file(socket);
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn folder(
        host_path: PathBuf,
        tag: &str,
        read_only: bool,
        backend: SharedFolderBackend,
    ) -> SharedFolder {
        SharedFolder {
            host_path,
            tag: tag.to_string(),
            read_only,
            backend,
        }
    }

    fn spec_with(folders: Vec<SharedFolder>) -> VmSpec {
        let mut spec = SeamlessVmSpec::windows_default("shared-test", PathBuf::from("/vm/t.qcow2"));
        spec.guest = GuestOs::Linux;
        spec.shared_folders = folders;
        spec
    }

    fn status(tag: &str, state: FolderState) -> FolderStatus {
        FolderStatus {
            tag: tag.to_string(),
            backend: SharedFolderBackend::NineP,
            read_only: true,
            host_path: PathBuf::from("/host/share"),
            socket: None,
            state,
        }
    }

    #[test]
    fn state_labels_are_exact() {
        assert_eq!(FolderState::Ready.label(), "ready");
        assert_eq!(FolderState::HostMissing.label(), "host-missing");
        assert_eq!(FolderState::HostNotDirectory.label(), "host-not-directory");
        assert_eq!(
            FolderState::HostSymlinkRefused.label(),
            "host-symlink-refused"
        );
        assert_eq!(FolderState::SocketAbsent.label(), "socket-absent");
        assert_eq!(FolderState::SocketRefused.label(), "socket-refused");
    }

    #[test]
    fn ninep_ready_missing_and_file_not_dir() {
        let fx = Fixture::new("ninep");
        let share = fx.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let file = fx.dir.join("afile");
        std::fs::write(&file, b"not a dir").unwrap();
        let spec = spec_with(vec![
            folder(share.clone(), "docs", true, SharedFolderBackend::NineP),
            folder(
                fx.dir.join("gone"),
                "gone",
                false,
                SharedFolderBackend::NineP,
            ),
            folder(file, "afile", false, SharedFolderBackend::NineP),
        ]);
        let statuses = folder_statuses(&spec);
        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[0].state, FolderState::Ready);
        assert_eq!(statuses[0].socket, None);
        assert!(statuses[0].read_only);
        assert_eq!(statuses[0].host_path, share);
        assert_eq!(statuses[1].state, FolderState::HostMissing);
        assert_eq!(statuses[2].state, FolderState::HostNotDirectory);
        assert!(!all_ready(&statuses));
    }

    #[cfg(unix)]
    #[test]
    fn ninep_symlinked_host_refused_target_intact() {
        let fx = Fixture::new("ninep-symlink");
        let target = fx.dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"keep").unwrap();
        let link = fx.dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let spec = spec_with(vec![folder(link, "docs", true, SharedFolderBackend::NineP)]);
        let statuses = folder_statuses(&spec);
        assert_eq!(statuses[0].state, FolderState::HostSymlinkRefused);
        // Probe is read-only and never followed the link.
        assert_eq!(std::fs::read(target.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn virtiofs_socket_absent() {
        let mut fx = Fixture::new("virtiofs-absent");
        let share = fx.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let tag = fx.unique_tag();
        let spec = spec_with(vec![folder(
            share,
            &tag,
            false,
            SharedFolderBackend::Virtiofs,
        )]);
        let statuses = folder_statuses(&spec);
        assert_eq!(statuses[0].state, FolderState::SocketAbsent);
        assert_eq!(statuses[0].socket, Some(virtiofs_socket_path(&tag)));
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_socket_present_is_ready() {
        let mut fx = Fixture::new("virtiofs-present");
        let share = fx.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        let tag = fx.unique_tag();
        let socket = virtiofs_socket_path(&tag);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let spec = spec_with(vec![folder(
            share,
            &tag,
            true,
            SharedFolderBackend::Virtiofs,
        )]);
        let statuses = folder_statuses(&spec);
        assert_eq!(statuses[0].state, FolderState::Ready);
        assert!(all_ready(&statuses));
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn virtiofs_socket_symlink_and_regular_file_refused() {
        let mut fx = Fixture::new("virtiofs-refused");
        let share = fx.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();

        // Symlink at the socket path, even pointing at a real
        // listening socket, is refused rather than followed.
        let tag = fx.unique_tag();
        let real = fx.dir.join("real.sock");
        let listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
        std::os::unix::fs::symlink(&real, virtiofs_socket_path(&tag)).unwrap();
        let spec = spec_with(vec![folder(
            share.clone(),
            &tag,
            false,
            SharedFolderBackend::Virtiofs,
        )]);
        assert_eq!(folder_statuses(&spec)[0].state, FolderState::SocketRefused);
        drop(listener);

        // A regular file squatting on the socket path is refused
        // and left untouched.
        let tag = fx.unique_tag();
        let socket = virtiofs_socket_path(&tag);
        std::fs::write(&socket, b"stale").unwrap();
        let spec = spec_with(vec![folder(
            share,
            &tag,
            false,
            SharedFolderBackend::Virtiofs,
        )]);
        assert_eq!(folder_statuses(&spec)[0].state, FolderState::SocketRefused);
        assert_eq!(std::fs::read(&socket).unwrap(), b"stale");
    }

    #[test]
    fn host_problem_takes_precedence_over_socket_state() {
        let mut fx = Fixture::new("precedence");
        let tag = fx.unique_tag();
        // Host missing AND socket absent: host state wins.
        let spec = spec_with(vec![folder(
            fx.dir.join("gone"),
            &tag,
            false,
            SharedFolderBackend::Virtiofs,
        )]);
        let statuses = folder_statuses(&spec);
        assert_eq!(statuses[0].state, FolderState::HostMissing);
        assert_eq!(statuses[0].socket, Some(virtiofs_socket_path(&tag)));
    }

    #[test]
    fn daemon_argvs_exact_format_and_ro_flag() {
        let spec = spec_with(vec![
            folder(
                PathBuf::from("/host/docs"),
                "docs",
                true,
                SharedFolderBackend::NineP,
            ),
            folder(
                PathBuf::from("/host/media"),
                "media",
                true,
                SharedFolderBackend::Virtiofs,
            ),
            folder(
                PathBuf::from("/host/work"),
                "work",
                false,
                SharedFolderBackend::Virtiofs,
            ),
        ]);
        assert_eq!(
            daemon_argvs(&spec),
            vec![
                vec![
                    "virtiofsd".to_string(),
                    "--socket-path=/tmp/crabbyfiles-virtiofs-media.sock".to_string(),
                    "--shared-dir=/host/media".to_string(),
                    "--cache=auto".to_string(),
                    "--readonly".to_string(),
                ],
                vec![
                    "virtiofsd".to_string(),
                    "--socket-path=/tmp/crabbyfiles-virtiofs-work.sock".to_string(),
                    "--shared-dir=/host/work".to_string(),
                    "--cache=auto".to_string(),
                ],
            ]
        );
        // 9p-only and folder-less specs plan no daemons.
        let ninep_only = spec_with(vec![folder(
            PathBuf::from("/host/docs"),
            "docs",
            false,
            SharedFolderBackend::NineP,
        )]);
        assert!(daemon_argvs(&ninep_only).is_empty());
        assert!(daemon_argvs(&spec_with(Vec::new())).is_empty());
    }

    #[test]
    fn render_plan_covers_both_backends() {
        let spec = spec_with(vec![
            folder(
                PathBuf::from("/host/docs"),
                "docs",
                true,
                SharedFolderBackend::NineP,
            ),
            folder(
                PathBuf::from("/host/media"),
                "media",
                false,
                SharedFolderBackend::Virtiofs,
            ),
        ]);
        let plan = render_plan(&spec);
        assert!(plan.contains("docs 9p ro host=/host/docs"), "{plan}");
        assert!(
            plan.contains("media virtiofs rw host=/host/media"),
            "{plan}"
        );
        assert!(
            plan.contains("QEMU serves 9p built-in, no daemon"),
            "{plan}"
        );
        assert!(
            plan.contains("socket: /tmp/crabbyfiles-virtiofs-media.sock"),
            "{plan}"
        );
        assert!(
            plan.contains(
                "daemon: virtiofsd --socket-path=/tmp/crabbyfiles-virtiofs-media.sock \
                 --shared-dir=/host/media --cache=auto"
            ),
            "{plan}"
        );
        assert!(
            plan.contains("mount -t 9p -o trans=virtio docs <mountpoint>"),
            "{plan}"
        );
        assert!(
            plan.contains("mount -t virtiofs media <mountpoint>"),
            "{plan}"
        );
        assert!(plan.contains("before QEMU starts"), "{plan}");
        assert!(
            plan.contains("vm-run --execute already spawns them"),
            "{plan}"
        );
        assert!(plan.ends_with('\n') && !plan.ends_with("\n\n"), "{plan:?}");
        assert!(plan.lines().all(|line| line == line.trim_end()), "{plan:?}");

        let empty = render_plan(&spec_with(Vec::new()));
        assert!(empty.contains("no shared folders planned"), "{empty}");
        assert!(empty.ends_with('\n') && !empty.ends_with("\n\n"));
    }

    #[test]
    fn render_status_lines_and_summary() {
        let mut media = status("media", FolderState::SocketAbsent);
        media.backend = SharedFolderBackend::Virtiofs;
        media.read_only = false;
        media.host_path = PathBuf::from("/host/media");
        media.socket = Some(PathBuf::from("/tmp/crabbyfiles-virtiofs-media.sock"));
        let rendered = render_status(&[status("docs", FolderState::Ready), media]);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3, "{rendered}");
        assert_eq!(lines[0], "docs 9p ready ro host=/host/share");
        assert_eq!(
            lines[1],
            "media virtiofs socket-absent rw host=/host/media \
             socket=/tmp/crabbyfiles-virtiofs-media.sock"
        );
        assert_eq!(lines[2], "summary: 2 folders, 1 ready, 1 not ready");
        assert!(rendered.ends_with('\n') && !rendered.ends_with("\n\n"));
        assert!(rendered.lines().all(|line| line == line.trim_end()));

        let empty = render_status(&[]);
        assert_eq!(empty, "summary: 0 folders, 0 ready, 0 not ready\n");
    }

    #[test]
    fn all_ready_matrix() {
        assert!(!all_ready(&[]));
        assert!(all_ready(&[status("a", FolderState::Ready)]));
        assert!(all_ready(&[
            status("a", FolderState::Ready),
            status("b", FolderState::Ready),
        ]));
        assert!(!all_ready(&[
            status("a", FolderState::Ready),
            status("b", FolderState::SocketAbsent),
        ]));
        assert!(!all_ready(&[status("a", FolderState::HostMissing)]));
    }

    #[test]
    fn proof20_duplicate_tags_never_ready_or_daemon() {
        let fx = Fixture::new("dup-tag");
        let a = fx.dir.join("a");
        let b = fx.dir.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        // 9p: spec validation rejects duplicate tags, so status
        // must not report both ready.
        let spec = spec_with(vec![
            folder(a.clone(), "data", true, SharedFolderBackend::NineP),
            folder(b.clone(), "data", true, SharedFolderBackend::NineP),
        ]);
        let statuses = folder_statuses(&spec);
        assert!(
            statuses.iter().all(|s| s.state != FolderState::Ready),
            "{statuses:?}"
        );
        assert!(
            statuses
                .iter()
                .all(|s| s.state.label().contains("duplicate")),
            "{statuses:?}"
        );
        assert!(!all_ready(&statuses));
        // Hand-built ready statuses with one tag twice are not
        // all-ready either.
        assert!(!all_ready(&[
            status("data", FolderState::Ready),
            status("data", FolderState::Ready),
        ]));
        // Virtiofs duplicates would derive one socket path for
        // two daemons: emit neither argv.
        let spec = spec_with(vec![
            folder(a, "data", true, SharedFolderBackend::Virtiofs),
            folder(b, "data", false, SharedFolderBackend::Virtiofs),
        ]);
        assert!(daemon_argvs(&spec).is_empty(), "{:?}", daemon_argvs(&spec));
        assert!(!all_ready(&folder_statuses(&spec)));
    }

    #[test]
    fn invalid_tags_refused_and_never_derive_socket() {
        let fx = Fixture::new("bad-tag");
        let share = fx.dir.join("share");
        std::fs::create_dir_all(&share).unwrap();
        for tag in [
            "../escape",
            ".hidden",
            "-option",
            "a/b",
            "a;$(id)",
            "",
            "..",
            "a b",
        ] {
            let spec = spec_with(vec![folder(
                share.clone(),
                tag,
                true,
                SharedFolderBackend::Virtiofs,
            )]);
            let statuses = folder_statuses(&spec);
            assert_eq!(statuses[0].state, FolderState::HostRefused, "tag {tag:?}");
            assert_eq!(statuses[0].socket, None, "tag {tag:?}");
            assert!(daemon_argvs(&spec).is_empty(), "tag {tag:?}");
        }
        assert!(valid_shared_tag("Docs_1.2-x"));
        assert_eq!(FolderState::HostRefused.label(), "host-refused");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_and_enotdir_not_masked_as_missing() {
        let fx = Fixture::new("parent-link");
        let real = fx.dir.join("real");
        std::fs::create_dir_all(real.join("share")).unwrap();
        let link = fx.dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let spec = spec_with(vec![folder(
            link.join("share"),
            "docs",
            true,
            SharedFolderBackend::NineP,
        )]);
        assert_eq!(
            folder_statuses(&spec)[0].state,
            FolderState::HostSymlinkRefused
        );
        // Host path through a regular file: ENOTDIR, not missing.
        let file = fx.dir.join("afile");
        std::fs::write(&file, b"x").unwrap();
        let spec = spec_with(vec![folder(
            file.join("share"),
            "docs",
            true,
            SharedFolderBackend::NineP,
        )]);
        assert_eq!(folder_statuses(&spec)[0].state, FolderState::HostRefused);
    }

    #[test]
    fn render_escapes_terminal_and_bidi_and_mount_hint_quotes() {
        let mut st = status("bad\u{1b}[31m\u{202e}tag", FolderState::Ready);
        st.host_path = PathBuf::from("/host/a\nb\u{202e}");
        let rendered = render_status(&[st]);
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert!(rendered.contains("\\u{1b}"), "{rendered:?}");
        assert!(rendered.contains("\\u{202e}"), "{rendered:?}");
        // Only the structural newlines survive.
        assert_eq!(rendered.lines().count(), 2, "{rendered:?}");

        let spec = spec_with(vec![folder(
            PathBuf::from("/host/docs"),
            "x;$(id)`id`",
            true,
            SharedFolderBackend::NineP,
        )]);
        let plan = render_plan(&spec);
        assert!(plan.contains("'x;$(id)`id`'"), "{plan}");
        assert!(!plan.contains("trans=virtio x;"), "{plan}");
    }
}
