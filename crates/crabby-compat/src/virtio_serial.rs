//! virtio-serial channel planning for the guest agent: the QEMU
//! fragments that connect a guest-side agent binary to the host
//! Unix socket the session validator serves
//! (`guest-agent serve`), as a dry-run plan.
//!
//! Honest scope: the guest-agent protocol and host transport
//! exist, but no guest binary does yet, and nothing here spawns
//! QEMU, binds a socket, or installs a guest driver. The plan
//! emits the chardev/virtio-serial/virtserialport fragments and
//! the guest-side steps as data so the executor slice has a
//! validated shape to spawn. The host socket is a Unix socket
//! by construction — a TCP chardev would expose the guest-agent
//! channel to the network, so there is no TCP variant.

use crate::vm::GuestOs;
use std::path::PathBuf;

/// virtio-serial port name the guest agent opens. Reverse-DNS
/// style, matching the vdagent convention
/// (`com.redhat.spice.0`) so guest udev/driver rules can key on
/// it unambiguously.
pub const GUEST_AGENT_PORT_NAME: &str = "org.crabbyfiles.guest-agent.0";

#[derive(Clone, Debug)]
pub struct VirtioSerialRequest {
    pub guest: GuestOs,
    /// Host Unix socket QEMU connects the chardev to. The host
    /// side (`guest-agent serve <path>`) must be listening on
    /// the same path before the guest agent connects.
    pub socket_path: PathBuf,
}

impl Default for VirtioSerialRequest {
    fn default() -> Self {
        Self {
            guest: GuestOs::Windows,
            socket_path: PathBuf::from("/run/user/1000/crabby-guest-agent.sock"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtioSerialPlan {
    /// QEMU argv fragments, in order: chardev, virtio-serial
    /// controller, virtserialport.
    pub qemu_fragments: Vec<String>,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

/// Validate a virtio-serial channel request and emit the dry-run
/// plan. Errors are collected, not first-only.
pub fn plan_virtio_serial(req: &VirtioSerialRequest) -> Result<VirtioSerialPlan, Vec<String>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let path = &req.socket_path;
    // Non-UTF8 must refuse, never lossy-mangle: QEMU would
    // connect to a different socket than the spec holds.
    let s = match path.to_str() {
        Some(s) => s.to_string(),
        None => {
            errors.push("guest-agent socket path is not valid UTF-8".into());
            String::new()
        }
    };
    let s = s.as_str();

    if !path.has_root() {
        errors.push(format!("guest-agent socket path {s} must be absolute"));
    }
    // The path rides in a QEMU option fragment and in a printed
    // shell step, unquoted: comma splits QEMU options, `=` splits
    // key/value, and shell metacharacters would execute when the
    // step is pasted. Canonical spelling only, too: empty, `.`
    // or `..` components resolve to a different socket.
    if s.contains(',')
        || s.chars().any(|c| {
            c.is_control()
                || crate::textfmt::is_format_char(c)
                || c.is_whitespace()
                || matches!(
                    c,
                    ';' | '$'
                        | '`'
                        | '\''
                        | '"'
                        | '\\'
                        | '|'
                        | '&'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '!'
                        | '='
                )
        })
        || s.starts_with("//")
        || s.contains("//")
        || s.split('/').any(|part| part == "." || part == "..")
        || s.ends_with('/')
        || path.file_name().is_none()
    {
        errors.push(format!(
            "guest-agent socket path {s:?} is not a canonical path free of \
             comma, whitespace, control, or shell/QEMU metacharacters \
             (the fragment must stay unambiguous)"
        ));
    }
    // sun_path is 108 bytes including the NUL terminator.
    if s.len() > 107 {
        errors.push(format!(
            "guest-agent socket path is {} bytes; sun_path allows at most 107",
            s.len()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            warnings.push(format!(
                "guest-agent socket parent {} does not exist yet; the host listener \
                 cannot bind until it is created",
                parent.display()
            ));
        }
    }
    if path.exists() {
        warnings.push(
            "a file already exists at the guest-agent socket path; the host listener \
             refuses to replace an existing path, so remove a stale socket first"
                .into(),
        );
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // server=off: QEMU connects as client to the socket the
    // host validator (`guest-agent serve`) binds at 0600.
    // server=on would make QEMU bind the same path the listener
    // must bind — both cannot own it, and no session would ever
    // connect (Remy cross-review, #399). Start the listener
    // first; hello-first applies once connected.
    let fragments = vec![
        format!("-chardev socket,id=crabby-agent,path={s},server=off"),
        "-device virtio-serial-pci,id=crabby-serial".into(),
        format!(
            "-device virtserialport,bus=crabby-serial.0,chardev=crabby-agent,\
             name={GUEST_AGENT_PORT_NAME}"
        ),
    ];

    let mut steps = vec![format!(
        "Start the host listener first: crabby-compat guest-agent serve {s} \
         (binds 0600, serves one validated session)"
    )];
    match req.guest {
        GuestOs::Linux => steps.push(format!(
            "In the Linux guest the port appears as /dev/virtio-ports/{GUEST_AGENT_PORT_NAME} \
             (udev symlink to the vport device); the guest agent opens it read/write — \
             no extra driver needed on a stock kernel"
        )),
        GuestOs::Windows => steps.push(
            "In the Windows guest install the virtio-win serial driver (vioser); the \
             port appears as a COM device whose friendly name carries the port name — \
             the guest agent must enumerate COM ports and match the name, never assume \
             a fixed COM number"
                .into(),
        ),
    }
    steps.push(
        "Guest agent speaks first (hello + capability negotiation); the host validator \
         refuses host-originated kinds inbound and anything past the negotiated caps"
            .into(),
    );
    warnings.push(
        "planning only: no QEMU spawned, no socket bound, and the guest-side agent \
         binary does not exist yet — a live channel is unverified"
            .into(),
    );

    Ok(VirtioSerialPlan {
        qemu_fragments: fragments,
        steps,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_plan_has_chardev_controller_and_port() {
        let req = VirtioSerialRequest {
            socket_path: PathBuf::from("/tmp/crabby-agent.sock"),
            ..VirtioSerialRequest::default()
        };
        let plan = plan_virtio_serial(&req).unwrap();
        assert_eq!(plan.qemu_fragments.len(), 3);
        assert!(plan.qemu_fragments[0].contains("path=/tmp/crabby-agent.sock"));
        assert!(plan.qemu_fragments[0].contains("server=off"));
        assert!(plan.qemu_fragments[1].contains("virtio-serial-pci"));
        assert!(plan.qemu_fragments[2].contains(GUEST_AGENT_PORT_NAME));
        assert!(plan.steps.iter().any(|s| s.contains("vioser")));
        assert!(plan.steps.iter().any(|s| s.contains("guest-agent serve")));
    }

    #[test]
    fn linux_plan_names_virtio_ports_path() {
        let req = VirtioSerialRequest {
            guest: GuestOs::Linux,
            socket_path: PathBuf::from("/tmp/crabby-agent.sock"),
        };
        let plan = plan_virtio_serial(&req).unwrap();
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("/dev/virtio-ports/org.crabbyfiles.guest-agent.0")));
    }

    #[test]
    fn hostile_socket_paths_refused_together() {
        for bad in [
            "relative.sock".to_string(),
            "/tmp/has space.sock".to_string(),
            "/tmp/comma,sock".to_string(),
            format!("/{}.sock", "a".repeat(120)),
        ] {
            let req = VirtioSerialRequest {
                socket_path: PathBuf::from(bad),
                ..VirtioSerialRequest::default()
            };
            assert!(plan_virtio_serial(&req).is_err());
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_socket_path_spelling_and_metachars_refused() {
        for bad in [
            "//tmp/crabby-agent.sock",
            "/tmp/./crabby-agent.sock",
            "/tmp/../tmp/crabby-agent.sock",
            "/tmp//crabby-agent.sock",
            "/tmp/x;y.sock",
            "/tmp/$(id).sock",
            "/tmp/x=y.sock",
            "/tmp/x`id`.sock",
            "/tmp/x'y.sock",
            "/tmp/x\"y.sock",
            "/tmp/x\\y.sock",
            "/tmp/x|y.sock",
            "/tmp/x&y.sock",
            "/",
            "/tmp/",
        ] {
            let req = VirtioSerialRequest {
                socket_path: PathBuf::from(bad),
                ..VirtioSerialRequest::default()
            };
            assert!(plan_virtio_serial(&req).is_err(), "{bad}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let req = VirtioSerialRequest {
                socket_path: PathBuf::from(std::ffi::OsString::from_vec(
                    b"/tmp/\xff.sock".to_vec(),
                )),
                ..VirtioSerialRequest::default()
            };
            assert!(
                plan_virtio_serial(&req).is_err(),
                "non-UTF8 must not lossy-mangle"
            );
        }
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_socket_path_format_chars_refused() {
        for bad in [
            "/tmp/evil\u{202e}.sock",
            "/tmp/evil\u{2060}.sock",
            "/tmp/evil\u{00ad}.sock",
        ] {
            let req = VirtioSerialRequest {
                socket_path: PathBuf::from(bad),
                ..VirtioSerialRequest::default()
            };
            assert!(plan_virtio_serial(&req).is_err(), "{bad:?} accepted");
        }
    }
}
