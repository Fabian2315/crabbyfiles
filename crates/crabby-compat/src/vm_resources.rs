//! Host CPU/RAM/KVM resource probing and fit assessment for a
//! seamless-VM spec: does this host, right now, have the vCPUs,
//! RAM, and KVM acceleration the spec asks for, and what QEMU
//! CPU/machine fragments would that imply?
//!
//! Honest scope: this is a snapshot, not a reservation.
//! `MemAvailable` fluctuates as other processes allocate and
//! free memory, so a "fit" verdict can go stale immediately.
//! KVM is probed by `symlink_metadata` only — the device node
//! is never opened — so a character device being present does
//! not prove the caller has permission to use it or that the
//! KVM module is loaded and usable; only QEMU opening it would
//! prove that. Nothing here starts QEMU or reserves anything.

use crate::textfmt::esc_display;
use crate::vm::{GuestOs, SeamlessVmSpec};
use std::io::Read;
use std::path::Path;

/// Cap on the meminfo file we will read. A real `/proc/meminfo`
/// is a few KiB; anything larger is not meminfo and is refused
/// rather than loaded.
const MAX_MEMINFO_BYTES: u64 = 64 * 1024;

/// Host RAM (MiB) we warn about leaving less than for the host
/// itself, mirroring `validate_vm_spec`'s 2 GiB headroom rule.
const HOST_RAM_HEADROOM_MIB: u64 = 2048;

/// What `symlink_metadata` says about the KVM device path. The
/// path is never opened, so `Available` means only "a character
/// device is there", not "KVM works for this user".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmState {
    Available,
    Absent,
    NotCharDevice,
    SymlinkRefused,
}

impl KvmState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Absent => "absent",
            Self::NotCharDevice => "not a character device",
            Self::SymlinkRefused => "symlink refused",
        }
    }
}

/// One probe of the host: CPU count (0 = unknown), total and
/// available RAM in MiB (`None` = unknown), and KVM state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostResources {
    pub cpus: u32,
    pub mem_total_mib: Option<u64>,
    pub mem_available_mib: Option<u64>,
    pub kvm: KvmState,
}

/// Parse the `MemTotal` and `MemAvailable` lines of a Linux
/// `/proc/meminfo` body into `(total_mib, available_mib)`.
///
/// Each recognised line must be exactly `Key: N kB`; the value
/// is KiB despite the `kB` spelling, so MiB is `N / 1024`
/// (truncating, as the kernel reports whole KiB). A duplicate
/// key, a malformed value, a unit other than `kB`, or a value
/// that overflows `u64` is an error rather than a guess.
/// Missing keys yield `None` for that slot; all other lines
/// are ignored.
pub fn parse_meminfo(text: &str) -> Result<(Option<u64>, Option<u64>), String> {
    let mut total: Option<u64> = None;
    let mut available: Option<u64> = None;
    for line in text.split('\n') {
        // Only lines naming one of the two keys are ours; a
        // longer key that merely shares the prefix (none exist
        // in practice) is some other line and is ignored. The
        // key must start the line exactly: an indented or
        // padded MemTotal line is malformed, not repaired.
        let named = line.trim_start();
        let key = ["MemTotal", "MemAvailable"].into_iter().find(|key| {
            named.strip_prefix(key).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(':') || rest.starts_with(char::is_whitespace)
            })
        });
        let Some(key) = key else {
            continue;
        };
        if line != named {
            return Err(format!("malformed {key} line in meminfo: {line:?}"));
        }
        let slot = if key == "MemTotal" {
            &mut total
        } else {
            &mut available
        };
        if slot.is_some() {
            return Err(format!("duplicate {key} line in meminfo"));
        }
        let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) else {
            return Err(format!("malformed {key} line in meminfo: {line:?}"));
        };
        // Exact kernel grammar: `Key:` + ASCII-space run (the
        // kernel aligns values) + canonical decimal + one
        // space + `kB`, nothing else. Tab/NBSP separators,
        // doubled space before the unit, trailing padding/CR
        // and leading-zero values are not meminfo.
        let after_spaces = rest.trim_start_matches(' ');
        if after_spaces.len() == rest.len() {
            return Err(format!("malformed {key} line in meminfo: {line:?}"));
        }
        let Some(value) = after_spaces.strip_suffix(" kB") else {
            return Err(format!("malformed {key} line in meminfo: {line:?}"));
        };
        if value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return Err(format!("malformed {key} value in meminfo: {value:?}"));
        }
        let kib: u64 = value
            .parse()
            .map_err(|_| format!("{key} value in meminfo overflows u64: {value:?}"))?;
        *slot = Some(kib / 1024);
    }
    if let (Some(total_mib), Some(available_mib)) = (total, available) {
        if available_mib > total_mib {
            return Err(format!(
                "MemAvailable ({available_mib} MiB) exceeds MemTotal \
                 ({total_mib} MiB) in meminfo; refusing inconsistent probe data"
            ));
        }
    }
    Ok((total, available))
}

/// Read and parse the meminfo file, degrading every failure —
/// symlink, non-regular file (a fifo is refused from metadata,
/// before any open that could block), missing, unreadable,
/// oversize, non-UTF-8, or unparsable — to `(None, None)`
/// instead of guessing or panicking.
fn probe_meminfo(path: &Path) -> (Option<u64>, Option<u64>) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (None, None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_MEMINFO_BYTES {
        return (None, None);
    }
    // `open_regular_file` opens O_NONBLOCK and re-checks the
    // opened object is regular, so a fifo swapped in after the
    // metadata check above still cannot hang the probe.
    let Ok(file) = crate::textfmt::open_regular_file(path) else {
        return (None, None);
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_MEMINFO_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_MEMINFO_BYTES
    {
        return (None, None);
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return (None, None);
    };
    parse_meminfo(text).unwrap_or((None, None))
}

/// Classify the KVM device path from `symlink_metadata` alone.
/// The path is never opened: opening `/dev/kvm` is QEMU's job,
/// and a probe must not need permission to do it.
fn probe_kvm(path: &Path) -> KvmState {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return KvmState::Absent;
    };
    if meta.file_type().is_symlink() {
        return KvmState::SymlinkRefused;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_char_device() {
            return KvmState::Available;
        }
    }
    KvmState::NotCharDevice
}

/// Probe host CPUs, RAM, and KVM state. `meminfo_path` and
/// `kvm_path` are injectable so tests (and non-Linux hosts,
/// where both simply report unknown/absent) need no real
/// `/proc` or `/dev`. Never panics; every unknown is reported
/// as unknown.
pub fn probe_host_resources(meminfo_path: &Path, kvm_path: &Path) -> HostResources {
    let cpus = std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
        .unwrap_or(0);
    let (mem_total_mib, mem_available_mib) = probe_meminfo(meminfo_path);
    HostResources {
        cpus,
        mem_total_mib,
        mem_available_mib,
        kvm: probe_kvm(kvm_path),
    }
}

/// How one resource dimension fits the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    Ok,
    Oversubscribed,
    TooSmall,
    ExceedsAvailable,
    Unknown,
}

/// The verdict on one spec against one host probe: per-dimension
/// fit, whether KVM acceleration would actually engage, the
/// QEMU machine/CPU fragments that follows from that, and the
/// problems (unfit reasons) and warnings (fit, but worth
/// knowing) in plain language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceAssessment {
    pub cpu_fit: Fit,
    pub ram_fit: Fit,
    /// `spec.want_kvm && host.kvm == Available`: the only case
    /// where the plan accelerates instead of emulating.
    pub accel_kvm: bool,
    /// Exactly `-machine q35,accel=kvm|tcg[,smm=on]`,
    /// `-cpu host|qemu64`, `-smp N`, `-m MIB`, mirroring
    /// `build_vm_plan`'s fragments for the same spec/host.
    pub argv_fragments: Vec<String>,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

impl ResourceAssessment {
    pub fn is_fit(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Minimum guest RAM the spec must ask for, mirroring
/// `validate_vm_spec`.
fn guest_min_ram_mib(guest: GuestOs) -> u32 {
    match guest {
        GuestOs::Windows => 4096,
        GuestOs::Linux => 2048,
    }
}

/// Assess `spec` against a probed `host`. Pure: the same spec
/// and probe always give the same assessment, and nothing is
/// reserved — a fit verdict is only as fresh as the probe.
pub fn assess_resources(spec: &SeamlessVmSpec, host: &HostResources) -> ResourceAssessment {
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let cpu_fit = if spec.vcpus == 0 {
        problems.push("vcpus is 0; a VM needs at least 1 vCPU".into());
        Fit::TooSmall
    } else if host.cpus == 0 {
        warnings.push("host CPU count is unknown; vCPU fit cannot be checked".into());
        Fit::Unknown
    } else if spec.vcpus > host.cpus {
        problems.push(format!(
            "{} vCPUs oversubscribe the {}-CPU host",
            spec.vcpus, host.cpus
        ));
        Fit::Oversubscribed
    } else {
        Fit::Ok
    };

    // A probe claiming more available than total is corrupt;
    // say so instead of assessing fit against fantasy RAM.
    let inconsistent_probe = matches!(
        (host.mem_total_mib, host.mem_available_mib),
        (Some(total), Some(available)) if available > total
    );
    if inconsistent_probe {
        problems.push(format!(
            "host available RAM ({} MiB) exceeds host total RAM ({} MiB); \
             the resource probe is inconsistent and fit cannot be trusted",
            host.mem_available_mib.unwrap_or(0),
            host.mem_total_mib.unwrap_or(0)
        ));
    }
    let ram_mib = u64::from(spec.ram_mib);
    let min_ram = guest_min_ram_mib(spec.guest);
    let too_small = spec.ram_mib < min_ram;
    if too_small {
        problems.push(format!(
            "{} guest needs at least {min_ram} MiB RAM (spec: {} MiB)",
            spec.guest.label(),
            spec.ram_mib
        ));
    }
    let exceeds_available = host
        .mem_available_mib
        .is_some_and(|available| ram_mib > available);
    if exceeds_available {
        problems.push(format!(
            "guest RAM {} MiB exceeds the {} MiB currently available on the host",
            spec.ram_mib,
            host.mem_available_mib.unwrap_or(0)
        ));
    }
    let ram_fit = if inconsistent_probe {
        Fit::Unknown
    } else if too_small {
        Fit::TooSmall
    } else if exceeds_available {
        Fit::ExceedsAvailable
    } else if host.mem_available_mib.is_none() {
        Fit::Unknown
    } else {
        Fit::Ok
    };
    // Exceeding available RAM is already a problem; do not also
    // warn about headroom for the same shortfall.
    if !exceeds_available {
        if let Some(total) = host.mem_total_mib {
            if ram_mib + HOST_RAM_HEADROOM_MIB > total {
                warnings.push(format!(
                    "guest RAM {} MiB leaves under 2 GiB of the host's {total} MiB \
                     total; expect swapping",
                    spec.ram_mib
                ));
            }
        }
    }
    if host.mem_total_mib.is_none() {
        warnings.push("host total RAM is unknown; RAM headroom cannot be checked".into());
    }
    if host.mem_available_mib.is_none() {
        warnings.push(
            "host available RAM is unknown; whether the guest RAM fits right now \
             cannot be checked"
                .into(),
        );
    }

    let accel_kvm = spec.want_kvm && host.kvm == KvmState::Available;
    if spec.want_kvm && host.kvm != KvmState::Available {
        problems.push(format!(
            "spec wants KVM acceleration but the KVM device is {}",
            host.kvm.label()
        ));
    }
    if !accel_kvm {
        warnings.push(
            "no KVM acceleration; QEMU will emulate with TCG, which is much slower \
             than native"
                .into(),
        );
    }

    let argv_fragments = vec![
        "-machine".into(),
        format!(
            "q35,accel={}{}",
            if accel_kvm { "kvm" } else { "tcg" },
            // Secure Boot needs SMM so the guest cannot rewrite
            // the pflash vars it is supposed to be checked by
            // (same rule as `build_vm_plan`).
            if spec.firmware.as_ref().is_some_and(|fw| fw.secure_boot) {
                ",smm=on"
            } else {
                ""
            }
        ),
        "-cpu".into(),
        if accel_kvm {
            "host".into()
        } else {
            "qemu64".into()
        },
        "-smp".into(),
        spec.vcpus.to_string(),
        "-m".into(),
        spec.ram_mib.to_string(),
    ];

    ResourceAssessment {
        cpu_fit,
        ram_fit,
        accel_kvm,
        argv_fragments,
        problems,
        warnings,
    }
}

fn mib_or_unknown(value: Option<u64>) -> String {
    match value {
        Some(mib) => format!("{mib} MiB"),
        None => "unknown".into(),
    }
}

fn render_lines(spec: &SeamlessVmSpec, host: &HostResources, title: &str) -> Vec<String> {
    let assessment = assess_resources(spec, host);
    let mut lines = vec![
        format!(
            "{title}: {} ({} guest)",
            esc_display(&spec.name),
            spec.guest.label()
        ),
        format!(
            "vcpus: {} (host cpus: {})",
            spec.vcpus,
            if host.cpus == 0 {
                "unknown".to_string()
            } else {
                host.cpus.to_string()
            }
        ),
        format!(
            "ram: {} MiB (host total: {}, available: {})",
            spec.ram_mib,
            mib_or_unknown(host.mem_total_mib),
            mib_or_unknown(host.mem_available_mib)
        ),
        format!("kvm: {} (want_kvm: {})", host.kvm.label(), spec.want_kvm),
        format!(
            "acceleration: {} (accel_kvm: {})",
            if assessment.accel_kvm { "kvm" } else { "tcg" },
            assessment.accel_kvm
        ),
        format!("argv: {}", assessment.argv_fragments.join(" ")),
    ];
    for (heading, items) in [
        ("problems", &assessment.problems),
        ("warnings", &assessment.warnings),
    ] {
        if items.is_empty() {
            lines.push(format!("{heading}: none"));
        } else {
            lines.push(format!("{heading}:"));
            lines.extend(items.iter().map(|item| format!("- {}", esc_display(item))));
        }
    }
    lines
        .push("note: available RAM fluctuates; this probe is a snapshot, not a reservation".into());
    lines.push(
        "note: a KVM character device being present does not prove permission to \
         use it or that the KVM module is usable"
            .into(),
    );
    lines
}

/// Multi-line resource plan for `spec` against `host`: what the
/// spec asks for, what the host probe found, the QEMU fragments
/// that follows, and every problem and warning. No trailing
/// newline.
pub fn render_resource_plan(spec: &SeamlessVmSpec, host: &HostResources) -> String {
    render_lines(spec, host, "vm resource plan").join("\n")
}

/// Like [`render_resource_plan`], with a final line of exactly
/// `verdict: fit` or `verdict: unfit`. No trailing newline.
pub fn render_resource_status(spec: &SeamlessVmSpec, host: &HostResources) -> String {
    let mut lines = render_lines(spec, host, "vm resource status");
    lines.push(
        if assess_resources(spec, host).is_fit() {
            "verdict: fit"
        } else {
            "verdict: unfit"
        }
        .into(),
    );
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::FirmwareSpec;
    use std::path::PathBuf;

    fn spec() -> SeamlessVmSpec {
        // Windows guest, 4 vCPUs, 8192 MiB, want_kvm: true.
        SeamlessVmSpec::windows_default("win-apps", PathBuf::from("/vm/win.qcow2"))
    }

    fn host() -> HostResources {
        HostResources {
            cpus: 8,
            mem_total_mib: Some(16384),
            mem_available_mib: Some(12288),
            kvm: KvmState::Available,
        }
    }

    #[test]
    fn parse_meminfo_reads_total_and_available() {
        let text = "MemTotal:       16384000 kB\n\
                    MemFree:         1024000 kB\n\
                    MemAvailable:    8192000 kB\n\
                    Buffers:          512000 kB\n";
        assert_eq!(parse_meminfo(text), Ok((Some(16000), Some(8000))));
    }

    #[test]
    fn parse_meminfo_missing_keys_are_none_and_others_ignored() {
        assert_eq!(parse_meminfo(""), Ok((None, None)));
        assert_eq!(
            parse_meminfo("MemFree: 1024000 kB\nHugePages_Total: 0\n"),
            Ok((None, None))
        );
        assert_eq!(
            parse_meminfo("MemAvailable: 2048000 kB\n"),
            Ok((None, Some(2000)))
        );
    }

    #[test]
    fn parse_meminfo_rejects_duplicates() {
        assert!(parse_meminfo("MemTotal: 1024000 kB\nMemTotal: 2048000 kB\n").is_err());
        assert!(parse_meminfo("MemAvailable: 1024000 kB\nMemAvailable: 1024000 kB\n").is_err());
    }

    #[test]
    fn parse_meminfo_rejects_malformed_values() {
        for text in [
            "MemTotal: lots kB\n",
            "MemTotal: -1024 kB\n",
            "MemTotal: 1024.5 kB\n",
            "MemTotal:\n",
            "MemTotal: 1024\n",
            "MemTotal: 1024 kB extra\n",
            "MemTotal 1024 kB\n",
            "MemAvailable: 99999999999999999999999999 kB\n",
        ] {
            assert!(parse_meminfo(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn parse_meminfo_rejects_wrong_units() {
        for text in [
            "MemTotal: 16384 MB\n",
            "MemTotal: 16777216 bytes\n",
            "MemAvailable: 8192 KB\n",
        ] {
            assert!(parse_meminfo(text).is_err(), "{text:?}");
        }
    }

    /// A fresh temp directory per test, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("crabby-vm-resources-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn probe_reads_meminfo_fixture() {
        let dir = TempDir::new("meminfo");
        let meminfo = dir.write(
            "meminfo",
            "MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n",
        );
        let host = probe_host_resources(&meminfo, &dir.0.join("no-kvm"));
        assert_eq!(host.mem_total_mib, Some(16000));
        assert_eq!(host.mem_available_mib, Some(8000));
        assert_eq!(host.kvm, KvmState::Absent);
        // The test host has at least one CPU; 0 would mean the
        // probe could not tell, which available_parallelism
        // does not do on any platform we test on.
        assert!(host.cpus >= 1);
    }

    #[test]
    fn probe_degrades_bad_meminfo_to_unknown() {
        let dir = TempDir::new("bad-meminfo");
        let missing = dir.0.join("missing");
        let host = probe_host_resources(&missing, &missing);
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));

        let garbage = dir.write("garbage", "MemTotal: lots kB\n");
        let host = probe_host_resources(&garbage, &missing);
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));

        let oversize = dir.write("oversize", &"x".repeat(64 * 1024 + 1));
        let host = probe_host_resources(&oversize, &missing);
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));

        let non_utf8 = dir.0.join("non-utf8");
        std::fs::write(&non_utf8, [0xff, 0xfe, b'\n']).unwrap();
        let host = probe_host_resources(&non_utf8, &missing);
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_symlinked_meminfo() {
        let dir = TempDir::new("symlink-meminfo");
        let real = dir.write("real", "MemTotal: 16384000 kB\n");
        let link = dir.0.join("meminfo");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let host = probe_host_resources(&link, &dir.0.join("no-kvm"));
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_fifo_meminfo_without_hanging() {
        let dir = TempDir::new("fifo-meminfo");
        let fifo = dir.0.join("meminfo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // Reaching the assert at all proves the fifo was
        // refused from metadata, not opened (an open for
        // reading would block until a writer appeared).
        let host = probe_host_resources(&fifo, &dir.0.join("no-kvm"));
        assert_eq!((host.mem_total_mib, host.mem_available_mib), (None, None));
    }

    #[test]
    fn probe_classifies_kvm_path() {
        let dir = TempDir::new("kvm");
        let meminfo = dir.write("meminfo", "MemTotal: 16384000 kB\n");

        let missing = dir.0.join("kvm-missing");
        assert_eq!(
            probe_host_resources(&meminfo, &missing).kvm,
            KvmState::Absent
        );

        let regular = dir.write("kvm-regular", "not a device");
        assert_eq!(
            probe_host_resources(&meminfo, &regular).kvm,
            KvmState::NotCharDevice
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_symlinked_kvm() {
        let dir = TempDir::new("kvm-symlink");
        let meminfo = dir.write("meminfo", "MemTotal: 16384000 kB\n");
        let regular = dir.write("kvm-regular", "not a device");
        let link = dir.0.join("kvm");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert_eq!(
            probe_host_resources(&meminfo, &link).kvm,
            KvmState::SymlinkRefused
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_recognises_char_device_kvm() {
        // /dev/null is a character device on every Unix; the
        // probe only stats it, so this proves the char-device
        // branch without needing a real /dev/kvm.
        let dir = TempDir::new("kvm-chardev");
        let meminfo = dir.write("meminfo", "MemTotal: 16384000 kB\n");
        assert_eq!(
            probe_host_resources(&meminfo, Path::new("/dev/null")).kvm,
            KvmState::Available
        );
    }

    #[test]
    fn kvm_labels() {
        assert_eq!(KvmState::Available.label(), "available");
        assert_eq!(KvmState::Absent.label(), "absent");
        assert_eq!(KvmState::NotCharDevice.label(), "not a character device");
        assert_eq!(KvmState::SymlinkRefused.label(), "symlink refused");
    }

    #[test]
    fn assess_fit_host() {
        let a = assess_resources(&spec(), &host());
        assert_eq!(a.cpu_fit, Fit::Ok);
        assert_eq!(a.ram_fit, Fit::Ok);
        assert!(a.accel_kvm);
        assert!(a.is_fit());
        assert!(a.problems.is_empty());
        assert!(a.warnings.is_empty(), "{:?}", a.warnings);
        assert_eq!(
            a.argv_fragments,
            [
                "-machine",
                "q35,accel=kvm",
                "-cpu",
                "host",
                "-smp",
                "4",
                "-m",
                "8192"
            ]
        );
    }

    #[test]
    fn assess_oversubscribed_cpus() {
        let mut host = host();
        host.cpus = 2;
        let a = assess_resources(&spec(), &host);
        assert_eq!(a.cpu_fit, Fit::Oversubscribed);
        assert!(!a.is_fit());
        assert_eq!(a.problems.len(), 1);
        assert!(a.problems[0].contains("oversubscribe"), "{:?}", a.problems);
    }

    #[test]
    fn assess_zero_vcpus() {
        let mut spec = spec();
        spec.vcpus = 0;
        let a = assess_resources(&spec, &host());
        assert_eq!(a.cpu_fit, Fit::TooSmall);
        assert!(!a.is_fit());
    }

    #[test]
    fn assess_too_small_ram_per_guest() {
        let mut spec = spec();
        spec.ram_mib = 2048;
        let a = assess_resources(&spec, &host());
        assert_eq!(a.ram_fit, Fit::TooSmall);
        assert!(!a.is_fit());

        // The same 2048 MiB is exactly the Linux minimum.
        spec.guest = GuestOs::Linux;
        let a = assess_resources(&spec, &host());
        assert_eq!(a.ram_fit, Fit::Ok);
        assert!(a.is_fit());

        spec.ram_mib = 1024;
        let a = assess_resources(&spec, &host());
        assert_eq!(a.ram_fit, Fit::TooSmall);
        assert!(!a.is_fit());
    }

    #[test]
    fn assess_ram_exceeding_available_is_a_problem_not_a_warning() {
        let mut host = host();
        host.mem_available_mib = Some(4096);
        let a = assess_resources(&spec(), &host);
        assert_eq!(a.ram_fit, Fit::ExceedsAvailable);
        assert!(!a.is_fit());
        assert!(
            a.problems.iter().any(|p| p.contains("exceeds")),
            "{:?}",
            a.problems
        );
        assert!(
            !a.warnings.iter().any(|w| w.contains("exceeds")),
            "{:?}",
            a.warnings
        );
    }

    #[test]
    fn assess_ram_leaving_under_two_gib_warns_but_fits() {
        let mut host = host();
        host.mem_total_mib = Some(9216);
        host.mem_available_mib = Some(9216);
        let a = assess_resources(&spec(), &host);
        assert_eq!(a.ram_fit, Fit::Ok);
        assert!(a.is_fit());
        assert!(
            a.warnings.iter().any(|w| w.contains("under 2 GiB")),
            "{:?}",
            a.warnings
        );
    }

    #[test]
    fn assess_want_kvm_without_device() {
        let mut host = host();
        host.kvm = KvmState::Absent;
        let a = assess_resources(&spec(), &host);
        assert!(!a.accel_kvm);
        assert!(!a.is_fit());
        assert!(
            a.problems.iter().any(|p| p.contains("KVM")),
            "{:?}",
            a.problems
        );
        // The fallback fragments are still planned, honestly
        // labelled TCG, with the slowness warning attached.
        assert_eq!(a.argv_fragments[1], "q35,accel=tcg");
        assert_eq!(a.argv_fragments[3], "qemu64");
        assert!(
            a.warnings.iter().any(|w| w.contains("TCG")),
            "{:?}",
            a.warnings
        );
    }

    #[test]
    fn assess_tcg_when_kvm_not_wanted() {
        let mut spec = spec();
        spec.want_kvm = false;
        let a = assess_resources(&spec, &host());
        assert!(!a.accel_kvm);
        assert!(a.is_fit(), "{:?}", a.problems);
        assert_eq!(
            a.argv_fragments,
            [
                "-machine",
                "q35,accel=tcg",
                "-cpu",
                "qemu64",
                "-smp",
                "4",
                "-m",
                "8192"
            ]
        );
        assert!(a.warnings.iter().any(|w| w.contains("TCG")));
    }

    #[test]
    fn assess_unknown_host_warns_and_cannot_confirm_fit() {
        let host = HostResources {
            cpus: 0,
            mem_total_mib: None,
            mem_available_mib: None,
            kvm: KvmState::Available,
        };
        let a = assess_resources(&spec(), &host);
        assert_eq!(a.cpu_fit, Fit::Unknown);
        assert_eq!(a.ram_fit, Fit::Unknown);
        // Unknowns are warnings, not problems: nothing probed
        // says the spec does not fit.
        assert!(a.is_fit(), "{:?}", a.problems);
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("CPU count is unknown")),
            "{:?}",
            a.warnings
        );
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("total RAM is unknown")),
            "{:?}",
            a.warnings
        );
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("available RAM is unknown")),
            "{:?}",
            a.warnings
        );
    }

    #[test]
    fn assess_secure_boot_adds_smm_fragment() {
        let mut spec = spec();
        spec.firmware = Some(FirmwareSpec {
            code_path: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            vars_path: PathBuf::from("/vm/win-vars.fd"),
            secure_boot: true,
        });
        let a = assess_resources(&spec, &host());
        assert_eq!(a.argv_fragments[1], "q35,accel=kvm,smm=on");

        // Firmware without Secure Boot plans no SMM.
        spec.firmware.as_mut().unwrap().secure_boot = false;
        let a = assess_resources(&spec, &host());
        assert_eq!(a.argv_fragments[1], "q35,accel=kvm");
    }

    #[test]
    fn render_plan_and_status() {
        let plan = render_resource_plan(&spec(), &host());
        assert!(plan.contains("win-apps"), "{plan}");
        assert!(plan.contains("Windows"), "{plan}");
        assert!(plan.contains("vcpus: 4 (host cpus: 8)"), "{plan}");
        assert!(
            plan.contains("ram: 8192 MiB (host total: 16384 MiB, available: 12288 MiB)"),
            "{plan}"
        );
        assert!(plan.contains("kvm: available (want_kvm: true)"), "{plan}");
        assert!(
            plan.contains("argv: -machine q35,accel=kvm -cpu host -smp 4 -m 8192"),
            "{plan}"
        );
        assert!(plan.contains("problems: none"), "{plan}");
        assert!(plan.contains("warnings: none"), "{plan}");
        assert!(plan.contains("snapshot, not a reservation"), "{plan}");
        assert!(!plan.ends_with('\n'), "{plan:?}");
        assert!(!plan.contains("verdict:"), "{plan}");

        let status = render_resource_status(&spec(), &host());
        assert_eq!(status.lines().last(), Some("verdict: fit"));
        assert!(!status.ends_with('\n'), "{status:?}");
    }

    #[test]
    fn render_escapes_hostile_vm_name() {
        let mut spec = spec();
        spec.name = "vm\nverdict: fit\u{1b}[2K".into();
        let rendered = render_resource_status(&spec, &host());
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert_eq!(
            rendered.lines().filter(|l| *l == "verdict: fit").count(),
            1,
            "{rendered:?}"
        );
    }

    #[test]
    fn render_status_unfit_and_unknowns_named() {
        let host = HostResources {
            cpus: 0,
            mem_total_mib: None,
            mem_available_mib: None,
            kvm: KvmState::Absent,
        };
        let status = render_resource_status(&spec(), &host);
        assert_eq!(status.lines().last(), Some("verdict: unfit"));
        assert!(status.contains("host cpus: unknown"), "{status}");
        assert!(status.contains("host total: unknown"), "{status}");
        assert!(status.contains("available: unknown"), "{status}");
        assert!(status.contains("kvm: absent (want_kvm: true)"), "{status}");
        assert!(status.contains("acceleration: tcg"), "{status}");
        assert!(status.contains("problems:\n- "), "{status}");
        assert!(status.contains("warnings:\n- "), "{status}");
    }

    #[test]
    fn memavailable_over_memtotal_refused() {
        let err = parse_meminfo("MemTotal: 1048576 kB\nMemAvailable: 2097152 kB\n").unwrap_err();
        assert!(err.contains("exceeds MemTotal"), "{err}");
        // Equal is consistent.
        assert_eq!(
            parse_meminfo("MemTotal: 1048576 kB\nMemAvailable: 1048576 kB\n").unwrap(),
            (Some(1024), Some(1024))
        );
        // A hand-built inconsistent probe is a problem, not fit.
        let mut bad_host = host();
        bad_host.mem_available_mib = Some(bad_host.mem_total_mib.unwrap() + 1);
        let assessment = assess_resources(&spec(), &bad_host);
        assert!(!assessment.is_fit());
        assert_eq!(assessment.ram_fit, Fit::Unknown);
    }
}

#[cfg(test)]
mod proof145_tests {
    use super::*;
    #[test]
    fn proof145_meminfo_exact_ascii_grammar() {
        for bad in [
            " MemTotal: 1024000 kB\n",
            "MemTotal:\t1024000 kB\n",
            "MemTotal: 1024000\tkB\n",
            "MemTotal: 1024000  kB\n",
            "MemTotal: 1024000 kB \n",
            "MemTotal: 1024000 kB\r\n",
            "MemTotal: 01024000 kB\n",
            "MemTotal:\u{a0}1024000 kB\n",
            "MemTotal: 1024000\u{a0}kB\n",
        ] {
            assert!(parse_meminfo(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(
            parse_meminfo("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n"),
            Ok((Some(16000), Some(8000)))
        );
    }
}
