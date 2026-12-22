//! SPICE display-channel planning for seamless VMs: the QEMU
//! `-spice` server fragment, the vdagent virtserialport channel
//! (clipboard, dynamic resolution, file drag-and-drop), and the
//! display device choice — as a dry-run plan.
//!
//! Honest scope: seamless windows/clipboard/drag-and-drop need
//! SPICE guest tools inside the guest (Windows: spice-guest-tools;
//! Linux: spice-vdagent). This module validates a requested SPICE
//! setup and emits the QEMU fragments and guest-side steps as
//! data. It does not spawn QEMU, open a socket, or install guest
//! tools; no real SPICE session is verified. The server is
//! loopback-only or a unix socket by construction — a SPICE
//! server reachable from the LAN would hand the guest console to
//! the network, so non-loopback binds are refused, and ticket
//! auth is required for TCP.

use crate::exec::shell_escape_posix;
use crate::vm::{ClipboardPolicy, GuestOs};
use std::io::Read;
use std::path::{Path, PathBuf};

/// How the SPICE server listens. There is deliberately no
/// non-loopback TCP variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpiceListen {
    /// `addr=127.0.0.1,port=N` plus ticket auth.
    LoopbackTcp { port: u16 },
    /// `unix=on,addr=<path>`; filesystem permissions are the
    /// access control, so no ticket is emitted.
    UnixSocket { path: PathBuf },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpiceDisplay {
    /// QXL: the classic SPICE display device, best guest-driver
    /// support on Windows.
    Qxl,
    /// virtio-gpu: better on Linux guests, needs virgl for 3D.
    VirtioGpu,
}

#[derive(Clone)]
pub struct SpiceRequest {
    pub guest: GuestOs,
    pub listen: SpiceListen,
    pub display: SpiceDisplay,
    /// vdagent channel: clipboard sync, dynamic resolution,
    /// file drag-and-drop. Without it SPICE is display+input only.
    pub vdagent: bool,
    pub clipboard: ClipboardPolicy,
    /// Image compression: `auto_glz` (default), `auto_lz`, `quic`,
    /// `glz`, `lz`, `off`. Validated against the QEMU allowlist.
    pub image_compression: String,
    /// Ticket password for TCP. `None` with TCP is refused:
    /// loopback is not authentication (any local process could
    /// connect to the guest console).
    pub ticket: Option<String>,
}

/// Manual `Debug`: the ticket is a password and must never
/// reach a log line through `{:?}` on the request.
impl std::fmt::Debug for SpiceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpiceRequest")
            .field("guest", &self.guest)
            .field("listen", &self.listen)
            .field("display", &self.display)
            .field("vdagent", &self.vdagent)
            .field("clipboard", &self.clipboard)
            .field("image_compression", &self.image_compression)
            .field("ticket", &self.ticket.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for SpiceRequest {
    fn default() -> Self {
        Self {
            guest: GuestOs::Windows,
            listen: SpiceListen::LoopbackTcp { port: 5900 },
            display: SpiceDisplay::Qxl,
            vdagent: true,
            clipboard: ClipboardPolicy {
                enabled: true,
                host_to_guest: true,
                guest_to_host: true,
                max_bytes: 1024 * 1024,
            },
            image_compression: "auto_glz".into(),
            ticket: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpicePlan {
    /// QEMU argv fragments, in order: display device, `-spice`,
    /// and (with vdagent) the chardev + virtserialport pair.
    pub qemu_fragments: Vec<String>,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

const COMPRESSIONS: [&str; 6] = ["auto_glz", "auto_lz", "quic", "glz", "lz", "off"];

fn shell_safe(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@+".contains(c))
}

/// Ticket length bounds: at least 8 characters (loopback is
/// not authentication), at most 128 (a longer "ticket" is a
/// pasted file, not a password, and must not ride in argv).
pub const MIN_TICKET_CHARS: usize = 8;
pub const MAX_TICKET_CHARS: usize = 128;
/// Clipboard policy cap ceiling: 16 MiB. A larger cap is a
/// data-exfiltration channel, not a clipboard.
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Unix-socket parent hygiene. The socket file's permissions
/// are the only access control in unix mode, so a parent
/// others can write (without the sticky bit that protects
/// `/tmp`) lets them replace the socket — refused. A
/// symlinked parent component lands the socket in the link
/// target — refused (macOS canonical `/tmp`/`/var`/`/etc`
/// links exempt, matching the VM socket guards). A merely
/// group/world-accessible parent is flagged as a warning.
fn socket_parent_checks(path: &Path, errors: &mut Vec<String>, warnings: &mut Vec<String>) {
    let Some(parent) = path.parent() else { return };
    for component in parent.ancestors() {
        if component.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(component) {
            if meta.file_type().is_symlink() {
                let canonical_ok = matches!(component.to_str(), Some("/tmp" | "/var" | "/etc"))
                    && component.file_name().is_some_and(|name| {
                        std::fs::canonicalize(component)
                            .map(|c| c == Path::new("/private").join(name))
                            .unwrap_or(false)
                    });
                if !canonical_ok {
                    errors.push(format!(
                        "SPICE unix socket parent {} passes through symlinked \
                         component {}; the socket would bind in the link target \
                         — use a plain directory",
                        parent.display(),
                        component.display()
                    ));
                    return;
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(parent) {
            let mode = meta.permissions().mode();
            if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                errors.push(format!(
                    "SPICE unix socket parent {} is group/world-writable \
                     without the sticky bit; another local user could replace \
                     the socket — use a private runtime dir (e.g. /run/user/$UID)",
                    parent.display()
                ));
            } else if mode & 0o077 != 0 {
                warnings.push(format!(
                    "SPICE unix socket parent {} is group/world-accessible; \
                     socket file permissions are the only access control \
                     (no ticket on a unix socket)",
                    parent.display()
                ));
            }
        }
    }
}

/// Validate a SPICE request and emit the dry-run plan. Errors are
/// collected, not first-only, so a caller can fix everything in
/// one pass.
pub fn plan_spice(req: &SpiceRequest) -> Result<SpicePlan, Vec<String>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if !COMPRESSIONS.contains(&req.image_compression.as_str()) {
        errors.push(format!(
            "image compression {:?} is not one of {}",
            req.image_compression,
            COMPRESSIONS.join("/")
        ));
    }

    let listen_fragment = match &req.listen {
        SpiceListen::LoopbackTcp { port } => {
            if *port < 1024 {
                errors.push(format!(
                    "SPICE port {port} is privileged; use an unprivileged port (>= 1024)"
                ));
            }
            if req.ticket.is_none() {
                errors.push(
                    "TCP SPICE requires a ticket password: loopback alone lets any local \
                     process connect to the guest console"
                        .into(),
                );
            }
            format!("port={port},addr=127.0.0.1")
        }
        SpiceListen::UnixSocket { path } => {
            // Non-UTF8 must refuse, never lossy-mangle: QEMU
            // would bind a different path than the spec holds.
            let s = match path.to_str() {
                Some(s) => s.to_string(),
                None => {
                    errors.push("SPICE unix socket path is not valid UTF-8".into());
                    String::new()
                }
            };
            if !path.has_root() {
                errors.push(format!("SPICE unix socket path {s} must be absolute"));
            }
            if s.contains(',') || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
                errors.push(format!(
                    "SPICE unix socket path {s:?} contains a comma, whitespace, or control \
                     character (the fragment must stay shell-unambiguous)"
                ));
            }
            if s.starts_with("//")
                || s.contains("//")
                || s.split('/').any(|part| part == ".." || part == ".")
            {
                errors.push(format!(
                    "SPICE unix socket path {s:?} must be canonical \
                     (no empty, '.' or '..' components)"
                ));
            }
            if s.ends_with('/') || path.file_name().is_none() {
                errors.push(format!(
                    "SPICE unix socket path {s:?} must name a socket file, not a directory"
                ));
            }
            // sun_path is 108 bytes including the NUL terminator.
            if s.len() > 107 {
                errors.push(format!(
                    "SPICE unix socket path is {} bytes; sun_path allows at most 107",
                    s.len()
                ));
            }
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    warnings.push(format!(
                        "SPICE unix socket parent {} does not exist yet; QEMU will fail to \
                         bind until it is created",
                        parent.display()
                    ));
                }
            }
            socket_parent_checks(path, &mut errors, &mut warnings);
            if path.exists() {
                warnings.push(
                    "a file already exists at the SPICE socket path; QEMU may refuse to \
                     bind over a stale socket"
                        .into(),
                );
            }
            if req.ticket.is_some() {
                warnings.push(
                    "ticket is ignored for unix-socket SPICE; socket file permissions are \
                     the access control"
                        .into(),
                );
            }
            // Shell-escape the interpolated path: the fragment
            // is printed for an operator to paste, so `;`/`$(...)`
            // in a stored path must stay one quoted argument.
            format!("unix=on,addr={}", shell_escape_posix(&s))
        }
    };

    if let Some(t) = &req.ticket {
        if t.chars().count() < MIN_TICKET_CHARS {
            errors.push(format!(
                "SPICE ticket must be at least {MIN_TICKET_CHARS} characters"
            ));
        }
        if t.chars().count() > MAX_TICKET_CHARS {
            errors.push(format!(
                "SPICE ticket must be at most {MAX_TICKET_CHARS} characters"
            ));
        }
        if !shell_safe(t) {
            errors.push(
                "SPICE ticket contains characters that cannot ride in a QEMU argv fragment".into(),
            );
        }
    }
    if req.clipboard.max_bytes > MAX_CLIPBOARD_BYTES {
        errors.push(format!(
            "clipboard byte cap {} exceeds the {MAX_CLIPBOARD_BYTES}-byte (16 MiB) maximum",
            req.clipboard.max_bytes
        ));
    }
    if req.clipboard.enabled && !req.vdagent {
        errors.push(
            "shared clipboard needs the vdagent channel; enable vdagent or disable clipboard"
                .into(),
        );
    }
    if req.clipboard.enabled && req.clipboard.max_bytes == 0 {
        errors.push("clipboard byte cap must be nonzero when clipboard is enabled".into());
    }
    if matches!(req.guest, GuestOs::Linux) && matches!(req.display, SpiceDisplay::Qxl) {
        warnings.push(
            "QXL on a Linux guest works but virtio-gpu is the better-supported display; \
             consider --display virtio-gpu"
                .into(),
        );
    }
    if matches!(req.guest, GuestOs::Windows) && matches!(req.display, SpiceDisplay::VirtioGpu) {
        warnings.push(
            "virtio-gpu on a Windows guest needs the virtio-win drivers installed first; \
             QXL works with the SPICE guest tools alone"
                .into(),
        );
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let display_fragment = match req.display {
        SpiceDisplay::Qxl => "-device qxl-vga,vgamem_mb=64".to_string(),
        SpiceDisplay::VirtioGpu => "-device virtio-gpu-pci".to_string(),
    };
    // Unix mode relies on socket file permissions, so ticketing is
    // disabled outright rather than left on with no password set
    // (whether QEMU would accept clients in that combination is
    // unverified — no QEMU on the build VM; the executor slice
    // must confirm against a real QEMU).
    let ticketing = match req.listen {
        SpiceListen::LoopbackTcp { .. } => "off",
        SpiceListen::UnixSocket { .. } => "on",
    };
    let mut spice = format!(
        "-spice {listen_fragment},disable-ticketing={ticketing},image-compression={}",
        req.image_compression
    );
    if let (SpiceListen::LoopbackTcp { .. }, Some(ticket)) = (&req.listen, &req.ticket) {
        spice.push_str(&format!(",password={ticket}"));
        warnings.push(
            "the -spice fragment is secret-bearing (it carries the ticket): do not log \
             or share the printed plan, and prefer setting the password via the QEMU \
             monitor at spawn time — QEMU argv is world-readable via /proc"
                .into(),
        );
    }
    if !req.clipboard.enabled && req.vdagent {
        // SPICE has no clipboard switch on the vdagent channel;
        // keep the channel for dynamic resolution/drag-and-drop
        // and disable clipboard at the client/policy layer.
        warnings.push(
            "clipboard disabled by policy: vdagent channel kept for dynamic resolution \
             and file drag-and-drop, so clipboard must be disabled in the SPICE client \
             (the channel itself cannot switch it off)"
                .into(),
        );
    }

    let mut fragments = vec![display_fragment, spice];
    let mut steps = vec![match req.guest {
        GuestOs::Windows => {
            "Install spice-guest-tools inside the Windows guest (vdagent + QXL driver)".into()
        }
        GuestOs::Linux => {
            "Install spice-vdagent inside the Linux guest and enable its service".into()
        }
    }];
    if req.vdagent {
        fragments.push("-chardev spicevmc,id=vdagent,name=vdagent".into());
        fragments.push("-device virtserialport,chardev=vdagent,name=com.redhat.spice.0".into());
        steps.push(if req.clipboard.enabled {
            format!(
                "Clipboard sync {} capped at {} bytes by policy; SPICE itself has no \
             per-direction switch, so direction limits are enforced by the host client",
                match (req.clipboard.host_to_guest, req.clipboard.guest_to_host) {
                    (true, true) => "both directions",
                    (true, false) => "host-to-guest only",
                    (false, true) => "guest-to-host only",
                    (false, false) => "neither direction (channel present for resolution only)",
                },
                req.clipboard.max_bytes
            )
        } else {
            "Clipboard disabled by policy; vdagent channel present for dynamic \
             resolution and file drag-and-drop only"
                .into()
        });
    }
    steps.push(
        "Connect a SPICE client (remote-viewer) to the planned endpoint; nothing was \
         spawned by this plan"
            .into(),
    );

    Ok(SpicePlan {
        qemu_fragments: fragments,
        steps,
        warnings,
    })
}

/// Read a SPICE ticket from a file so it never rides in argv
/// (visible in `ps` and shell history). Capped at 4 KiB; one
/// trailing newline (LF or CRLF) is trimmed. Errors never echo
/// the file contents.
pub fn read_ticket_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat ticket file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "ticket file {} must be a regular file, not a symlink or special file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "ticket file {} is group/world-accessible (mode {:o}); a SPICE \
                 ticket is a password — chmod 600 it first",
                path.display(),
                meta.permissions().mode() & 0o777
            ));
        }
    }
    let mut buf = Vec::new();
    open_no_follow(path, &meta)
        .and_then(|f| f.take(4097).read_to_end(&mut buf))
        .map_err(|e| format!("cannot read ticket file {}: {e}", path.display()))?;
    if buf.len() > 4096 {
        return Err(format!(
            "ticket file {} is over the 4 KiB cap",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("ticket file {} is not valid UTF-8", path.display()))?;
    let ticket = text.strip_suffix('\n').unwrap_or(&text);
    let ticket = ticket.strip_suffix('\r').unwrap_or(ticket);
    if ticket.is_empty() {
        return Err(format!("ticket file {} is empty", path.display()));
    }
    if ticket.chars().any(|c| c.is_control()) {
        return Err(format!(
            "ticket file {} contains control characters (one line only)",
            path.display()
        ));
    }
    Ok(ticket.to_string())
}

/// Open without following a final symlink, closing the
/// stat-then-open swap window (Remy, #400). O_NOFOLLOW values:
/// Linux 0o400000, macOS/BSD 0x0100; other platforms fall back
/// to the symlink_metadata check above.
fn open_no_follow(path: &Path, expected: &std::fs::Metadata) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        opts.custom_flags(FLAGS);
    }
    let file = opts.open(path)?;
    // The opened object itself must be a regular file.
    // O_NONBLOCK keeps a FIFO swapped in after the stat from
    // blocking the open itself; O_NOFOLLOW refuses a
    // swapped-in symlink.
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ticket file is not a regular file",
        ));
    }
    // The mode gate above ran on the pre-open stat: prove the
    // opened handle is that same inode (a same-shaped regular
    // file swapped in between could be group/world-readable,
    // or simply not the ticket the operator chmodded).
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (opened.dev(), opened.ino()) != (expected.dev(), expected.ino())
            || opened.permissions().mode() & 0o077 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ticket file changed while opening",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = expected;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_req() -> SpiceRequest {
        SpiceRequest {
            ticket: Some("correct-horse".into()),
            ..SpiceRequest::default()
        }
    }

    #[test]
    fn loopback_tcp_plan_has_display_spice_and_vdagent() {
        let plan = plan_spice(&tcp_req()).unwrap();
        assert_eq!(plan.qemu_fragments.len(), 4);
        assert!(plan.qemu_fragments[0].contains("qxl-vga"));
        assert!(plan.qemu_fragments[1].contains("addr=127.0.0.1"));
        assert!(plan.qemu_fragments[1].contains("password=correct-horse"));
        assert!(plan.qemu_fragments[3].contains("com.redhat.spice.0"));
        assert!(plan.steps.iter().any(|s| s.contains("spice-guest-tools")));
    }

    #[test]
    fn tcp_without_ticket_is_refused() {
        let err = plan_spice(&SpiceRequest::default()).unwrap_err();
        assert!(err.iter().any(|e| e.contains("ticket")), "{err:?}");
    }

    #[test]
    fn unix_socket_needs_no_ticket_and_warns_if_given() {
        let req = SpiceRequest {
            listen: SpiceListen::UnixSocket {
                path: PathBuf::from("/run/user/1000/crabby-spice.sock"),
            },
            ticket: Some("correct-horse".into()),
            ..SpiceRequest::default()
        };
        let plan = plan_spice(&req).unwrap();
        assert!(plan.qemu_fragments[1].contains("unix=on"));
        assert!(!plan.qemu_fragments[1].contains("password="));
        assert!(plan.warnings.iter().any(|w| w.contains("ignored")));
    }

    #[test]
    fn clipboard_without_vdagent_and_bad_compression_refused_together() {
        let req = SpiceRequest {
            vdagent: false,
            image_compression: "zip".into(),
            ..tcp_req()
        };
        let err = plan_spice(&req).unwrap_err();
        assert_eq!(err.len(), 2, "{err:?}");
    }

    #[test]
    fn privileged_port_and_relative_socket_refused() {
        let req = SpiceRequest {
            listen: SpiceListen::LoopbackTcp { port: 590 },
            ..tcp_req()
        };
        assert!(plan_spice(&req).unwrap_err()[0].contains("privileged"));
        let req = SpiceRequest {
            listen: SpiceListen::UnixSocket {
                path: PathBuf::from("relative.sock"),
            },
            ..SpiceRequest::default()
        };
        assert!(plan_spice(&req).unwrap_err()[0].contains("absolute"));
    }

    #[test]
    fn clipboard_disabled_keeps_channel_and_says_so() {
        let mut req = tcp_req();
        req.clipboard.enabled = false;
        let plan = plan_spice(&req).unwrap();
        // Channel kept for dynamic resolution/drag-and-drop.
        assert_eq!(plan.qemu_fragments.len(), 4);
        assert!(plan.warnings.iter().any(|w| w.contains("client")));
        assert!(plan.steps.iter().any(|s| s.contains("disabled by policy")));
    }

    #[test]
    fn review_notes_socket_and_ticket_hardening() {
        // TCP plan warns the fragment is secret-bearing.
        let plan = plan_spice(&tcp_req()).unwrap();
        assert!(plan.warnings.iter().any(|w| w.contains("secret-bearing")));
        assert!(plan.qemu_fragments[1].contains("disable-ticketing=off"));
        // Unix mode disables ticketing (socket perms are the gate).
        let req = SpiceRequest {
            listen: SpiceListen::UnixSocket {
                path: PathBuf::from("/tmp/crabby-spice.sock"),
            },
            ..SpiceRequest::default()
        };
        let plan = plan_spice(&req).unwrap();
        assert!(plan.qemu_fragments[1].contains("disable-ticketing=on"));
        // Whitespace and over-long sun_path refused.
        for bad in [
            "/tmp/has space.sock".to_string(),
            format!("/{}.sock", "a".repeat(120)),
        ] {
            let req = SpiceRequest {
                listen: SpiceListen::UnixSocket {
                    path: PathBuf::from(bad),
                },
                ..SpiceRequest::default()
            };
            assert!(plan_spice(&req).is_err());
        }
    }
    #[test]
    fn ticket_file_read_trims_newline_and_refuses_hostile() {
        let dir = std::env::temp_dir().join(format!("crabby-spice-ticket-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("ticket");
        std::fs::write(&good, "correct-horse\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_ticket_file(&good).unwrap(), "correct-horse");
        std::fs::write(&good, "correct-horse\r\n").unwrap();
        assert_eq!(read_ticket_file(&good).unwrap(), "correct-horse");
        std::fs::write(&good, "two\nlines\n").unwrap();
        assert!(read_ticket_file(&good).unwrap_err().contains("control"));
        std::fs::write(&good, "").unwrap();
        assert!(read_ticket_file(&good).unwrap_err().contains("empty"));
        std::fs::write(&good, "x".repeat(4097)).unwrap();
        assert!(read_ticket_file(&good).unwrap_err().contains("cap"));
        assert!(read_ticket_file(&dir.join("missing")).is_err());
        assert!(read_ticket_file(&dir).unwrap_err().contains("regular file"));
        #[cfg(unix)]
        {
            let link = dir.join("link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&good, &link).unwrap();
            assert!(read_ticket_file(&link)
                .unwrap_err()
                .contains("regular file"));
            // A fifo swapped in after the stat must refuse at
            // open, not block: exercise open_no_follow directly.
            let fifo = dir.join("pipe");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            let fifo_meta = std::fs::symlink_metadata(&fifo).unwrap();
            assert!(open_no_follow(&fifo, &fifo_meta).is_err());
            // A regular file whose identity differs from the
            // pre-open stat (swapped in between) refuses too.
            let good_meta = std::fs::symlink_metadata(&good).unwrap();
            let other = dir.join("other");
            std::fs::write(&other, "other-ticket").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(open_no_follow(&other, &good_meta).is_err());
            assert!(open_no_follow(&good, &good_meta).is_ok());
            assert!(read_ticket_file(&fifo)
                .unwrap_err()
                .contains("regular file"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_redacts_ticket_and_caps_enforced() {
        let req = tcp_req();
        let shown = format!("{req:?}");
        assert!(!shown.contains("correct-horse"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");

        // Over-long and too-short tickets refused.
        let mut req = tcp_req();
        req.ticket = Some("a".repeat(MAX_TICKET_CHARS + 1));
        assert!(plan_spice(&req)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("at most")));
        req.ticket = Some("short".into());
        assert!(plan_spice(&req)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("at least")));

        // Clipboard cap ceiling.
        let mut req = tcp_req();
        req.clipboard.max_bytes = MAX_CLIPBOARD_BYTES + 1;
        assert!(plan_spice(&req)
            .unwrap_err()
            .iter()
            .any(|e| e.contains("16 MiB")));
        req.clipboard.max_bytes = MAX_CLIPBOARD_BYTES;
        assert!(plan_spice(&req).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_parent_and_path_hardening() {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-spice-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let req_at = |path: PathBuf| SpiceRequest {
            listen: SpiceListen::UnixSocket { path },
            ..SpiceRequest::default()
        };
        // Non-UTF8 socket path refused, not lossy-mangled.
        let bad = PathBuf::from(std::ffi::OsString::from_vec(b"/tmp/bad\xff.sock".to_vec()));
        assert!(plan_spice(&req_at(bad))
            .unwrap_err()
            .iter()
            .any(|e| e.contains("UTF-8")));
        // Hostile-but-valid path is shell-escaped in the fragment.
        let plan = plan_spice(&req_at(dir.join("a;$(id).sock"))).unwrap();
        assert!(
            plan.qemu_fragments[1].contains("addr='"),
            "{:?}",
            plan.qemu_fragments
        );
        assert!(
            !plan.qemu_fragments[1].contains("addr=/"),
            "{:?}",
            plan.qemu_fragments
        );
        // Group/world-writable parent without sticky bit refused.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(plan_spice(&req_at(dir.join("s.sock")))
            .unwrap_err()
            .iter()
            .any(|e| e.contains("writable")));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Symlinked parent component refused.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(plan_spice(&req_at(link.join("s.sock")))
            .unwrap_err()
            .iter()
            .any(|e| e.contains("symlinked")));
        // World-readable ticket file refused.
        let ticket = dir.join("ticket");
        std::fs::write(&ticket, "correct-horse\n").unwrap();
        std::fs::set_permissions(&ticket, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_ticket_file(&ticket)
            .unwrap_err()
            .contains("group/world-accessible"));
        std::fs::set_permissions(&ticket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_ticket_file(&ticket).unwrap(), "correct-horse");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_socket_path_spelling_refused() {
        for bad in ["//tmp/spice.sock", "/tmp/./spice.sock", "/tmp//spice.sock"] {
            let req = SpiceRequest {
                listen: SpiceListen::UnixSocket {
                    path: PathBuf::from(bad),
                },
                ..SpiceRequest::default()
            };
            assert!(plan_spice(&req).is_err(), "{bad}");
        }
    }
}
