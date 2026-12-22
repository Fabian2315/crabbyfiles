//! Deep plan validation and generated-config text for the
//! installer: detailed partition geometry, locale / timezone /
//! keyboard profiles, user account files, fstab and bootloader
//! configuration (GRUB UEFI/BIOS and systemd-boot).
//!
//! Everything here is **plan text only**. Functions return
//! strings, argument vectors and validation reports; nothing
//! opens a device, runs a command, or writes a file. The
//! privileged helper (docs/DISTRO_INSTALLER.md gate 1) would
//! consume a bundle like this after the QEMU/hardware gates;
//! `execute_real` in `model` still always refuses. Generated
//! files carry clearly-marked placeholder UUIDs that a real
//! helper must replace with the UUIDs read back after format,
//! and the user password never appears in any generated text:
//! the shadow entry in this plan text carries an explicit
//! password-pending marker (a placeholder, not a set
//! password — the hash cannot be sealed into the plan,
//! because its salt is drawn at execute time). The
//! execution backend replaces the marker with a
//! SHA-512-crypt (`$6$`) hash of the password transported
//! on the user-password fd — see `crate::shadow_crypt`,
//! `helper::InstallSecrets` and docs/DISTRO_HELPER.md for
//! the two-secret protocol.

use crate::model::{
    InstallerState, PartitionMode, RootFs, KEYBOARDS, LANGUAGES, MIN_INSTALL_GIB, TIMEZONES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. "esp-too-small".
    pub code: &'static str,
    pub message: String,
}

impl Issue {
    fn err(code: &'static str, message: String) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message,
        }
    }
    fn warn(code: &'static str, message: String) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub issues: Vec<Issue>,
}

impl ValidationReport {
    pub fn errors(&self) -> Vec<&Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect()
    }
    pub fn warnings(&self) -> Vec<&Issue> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
            .collect()
    }
    pub fn is_ok(&self) -> bool {
        self.errors().is_empty()
    }
    pub fn extend(&mut self, other: ValidationReport) {
        self.issues.extend(other.issues);
    }
}

// ---------- detailed partition geometry ----------

pub const MIB_PER_GIB: u64 = 1024;
/// GPT: first usable sector is after the protective MBR +
/// header + entries; installers align the first partition to
/// 1 MiB and reserve the last MiB for the backup GPT.
pub const GPT_HEAD_RESERVE_MIB: u64 = 1;
pub const GPT_TAIL_RESERVE_MIB: u64 = 1;
pub const MIN_ESP_MIB: u64 = 256;
pub const RECOMMENDED_ESP_MIB: u64 = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedPartition {
    pub number: u32,
    pub device_node: String,
    pub mount: String,
    /// `None` when reusing an existing partition whose exact
    /// offset the prototype has not probed (manual/alongside).
    pub start_mib: Option<u64>,
    pub size_mib: u64,
    pub fs: String,
    pub format: bool,
    /// GPT type / flags vocabulary: "esp", "swap", "luks",
    /// "root", "home".
    pub role: &'static str,
    /// Placeholder until the helper reads the real UUID back
    /// after formatting. Never a fabricated "real" UUID.
    /// For a LUKS root this is the LUKS *container* UUID
    /// (crypttab/cryptopts/cryptomount); the filesystem inside
    /// has its own distinct placeholder below. Conflating the
    /// two layers is the classic unbootable-LUKS bug.
    pub uuid_placeholder: String,
    /// Inner filesystem UUID placeholder, only for a LUKS
    /// root (fstab `UUID=`, kernel `root=UUID=`, GRUB search).
    /// Distinct from the container and from the ESP.
    pub inner_uuid_placeholder: Option<String>,
}

impl DetailedPartition {
    /// Filesystem UUID placeholder (inner layer for LUKS).
    pub fn fs_uuid_placeholder(&self) -> &str {
        self.inner_uuid_placeholder
            .as_deref()
            .unwrap_or(&self.uuid_placeholder)
    }
}

impl DetailedPartition {
    pub fn end_mib(&self) -> Option<u64> {
        // Saturating: a hostile start+size must read as
        // beyond-disk, never wrap back inside it.
        self.start_mib.map(|s| s.saturating_add(self.size_mib))
    }
}

/// Linux partition-node naming: a disk name ending in a
/// digit takes a `p` separator (nvme0n1 -> nvme0n1p2,
/// mmcblk0 -> mmcblk0p2, nbd0 -> nbd0p1, loop0 -> loop0p1);
/// otherwise the number appends directly (sda -> sda2,
/// vda -> vda2). This is the kernel's rule, not a prefix list.
pub fn partition_node(disk_device: &str, number: u32) -> String {
    let base = disk_device.rsplit('/').next().unwrap_or(disk_device);
    if base.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
        format!("{disk_device}p{number}")
    } else {
        format!("{disk_device}{number}")
    }
}

/// Partition number from an existing node name (`/dev/sda3`
/// -> 3, `/dev/nvme0n1p2` -> 2), for manual selections whose
/// number is whatever the existing table says.
pub fn existing_partition_number(device_node: &str) -> Option<u32> {
    let base = device_node.rsplit('/').next().unwrap_or(device_node);
    let digits: String = base
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() || digits.len() == base.len() {
        return None;
    }
    digits.parse().ok().filter(|n| *n >= 1)
}

fn placeholder_uuid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

/// Expand the coarse layout into numbered partitions with
/// 1 MiB-aligned offsets (erase mode), new partitions in the
/// freed tail (alongside), or reused-partition entries with
/// unknown offsets (manual / alongside ESP). Sizes are
/// MiB-precision throughout.
pub fn detailed_partitions(state: &InstallerState) -> Vec<DetailedPartition> {
    let Some(disk) = state.selected_disk() else {
        return Vec::new();
    };
    let layout = state.layout();
    let mut out = Vec::new();
    let mut cursor = GPT_HEAD_RESERVE_MIB;
    // Alongside new partitions live in the freed tail, in
    // layout order (bios_grub, root, swap on BIOS; root, swap
    // on UEFI where the ESP is the reused existing one).
    let disk_mib = u64::from(disk.size_gib) * MIB_PER_GIB;
    // Freed tail ends one MiB before the disk end: the
    // backup GPT lives in the final MiB.
    let mut alongside_cursor = disk_mib
        .saturating_sub(GPT_TAIL_RESERVE_MIB)
        .saturating_sub(u64::from(state.alongside_gib) * MIB_PER_GIB);
    // Created partitions in alongside mode are numbered after
    // the existing table, so their nodes never collide with
    // an existing partition (e.g. the Windows partition being
    // shrunk). Erase mode numbers from 1 on a fresh table.
    let mut next_created_number = if state.mode == PartitionMode::Alongside {
        disk.partitions
            .iter()
            .filter_map(|part| existing_partition_number(&part.name))
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    } else {
        1
    };
    for (i, p) in layout.iter().enumerate() {
        let role = match p.mount.as_str() {
            "/boot/efi" => "esp",
            "bios_grub" => "bios_grub",
            "/" => {
                if state.encrypt_root {
                    "luks"
                } else {
                    "root"
                }
            }
            "/home" => "home",
            "swap" => "swap",
            _ => "root",
        };
        let mut size_mib = p.effective_size_mib();
        // Erase layout sums to the whole disk; the last
        // partition absorbs the GPT head+tail reserves so the
        // detailed geometry fits inside the disk exactly.
        if state.mode == PartitionMode::EraseDisk && i + 1 == layout.len() {
            size_mib = size_mib.saturating_sub(GPT_HEAD_RESERVE_MIB + GPT_TAIL_RESERVE_MIB);
        }
        let existing_device = p.device.clone();
        let start_mib = match state.mode {
            PartitionMode::EraseDisk => {
                let start = cursor;
                cursor = cursor.saturating_add(size_mib);
                Some(start)
            }
            PartitionMode::Alongside if existing_device.is_none() => {
                let start = alongside_cursor;
                alongside_cursor = alongside_cursor.saturating_add(size_mib);
                Some(start)
            }
            _ => None,
        };
        // Manual/alongside-ESP partitions keep their real
        // node and number; created partitions take the next
        // free number (erase: layout order from 1; alongside:
        // after the existing table).
        let (number, device_node) = match &existing_device {
            Some(device) => (
                existing_partition_number(device).unwrap_or((i + 1) as u32),
                device.clone(),
            ),
            None => {
                let number = next_created_number;
                next_created_number = next_created_number.saturating_add(1);
                (number, partition_node(&disk.device, number))
            }
        };
        out.push(DetailedPartition {
            number,
            device_node,
            mount: p.mount.clone(),
            start_mib,
            size_mib,
            fs: p.fs.clone(),
            format: p.format,
            role,
            uuid_placeholder: placeholder_uuid(number),
            inner_uuid_placeholder: if role == "luks" {
                // Distinct layer, distinct placeholder space.
                Some(placeholder_uuid(number.saturating_add(1000)))
            } else {
                None
            },
        });
    }
    out
}

/// Structural validation of a detailed partition plan. This is
/// deliberately stricter than the wizard's step checks: it is
/// the last line of defence a privileged helper would re-run
/// before touching a disk.
pub fn validate_partition_plan(
    state: &InstallerState,
    parts: &[DetailedPartition],
) -> ValidationReport {
    let mut r = ValidationReport::default();
    let Some(disk) = state.selected_disk() else {
        r.issues
            .push(Issue::err("no-disk", "no target disk selected".into()));
        return r;
    };
    if disk.is_boot_medium {
        r.issues.push(Issue::err(
            "boot-medium",
            format!("{} is the live boot medium", disk.device),
        ));
    }
    if parts.is_empty() {
        r.issues
            .push(Issue::err("empty-plan", "partition plan is empty".into()));
        return r;
    }
    // GPT holds at most 128 entries; refuse before the
    // pairwise duplicate scan so a hostile plan cannot make
    // validation quadratic (or allocate unbounded issues).
    if parts.len() > 128 {
        r.issues.push(Issue::err(
            "too-many-partitions",
            format!(
                "{} partitions exceed the GPT entry table (128)",
                parts.len()
            ),
        ));
        return r;
    }
    // Per-partition allowlists and cross-field consistency.
    // Every field below is interpolated into generated config
    // text (fstab, crypttab, GRUB, the sealed manifest), so a
    // value outside its vocabulary is an injection vector,
    // not merely an odd plan: refuse it here even when the
    // mount-specific checks further down would not look at it
    // (an extra "/var" partition, say).
    let mut seen_uuids: Vec<&str> = Vec::new();
    for p in parts {
        if !(1..=128).contains(&p.number) {
            r.issues.push(Issue::err(
                "partition-number",
                format!(
                    "partition number {} is outside the GPT range 1..=128",
                    p.number
                ),
            ));
        }
        if p.size_mib == 0 {
            r.issues.push(Issue::err(
                "partition-empty",
                format!("partition {} ({}) has zero size", p.number, p.mount),
            ));
        }
        if p.device_node != partition_node(&disk.device, p.number) {
            r.issues.push(Issue::err(
                "partition-device-unbound",
                format!(
                    "partition device {:?} is not partition {} of target {:?}",
                    p.device_node, p.number, disk.device
                ),
            ));
        }
        if !matches!(
            p.mount.as_str(),
            "/" | "/boot"
                | "/boot/efi"
                | "/home"
                | "/var"
                | "/var/log"
                | "/tmp"
                | "/opt"
                | "/srv"
                | "/usr"
                | "/usr/local"
                | "swap"
                | "bios_grub"
        ) {
            r.issues.push(Issue::err(
                "partition-mount",
                format!("mount {:?} is not in the plan allowlist", p.mount),
            ));
        }
        if !matches!(
            p.fs.as_str(),
            "fat32" | "vfat" | "ext4" | "ext3" | "ext2" | "btrfs" | "xfs" | "swap" | "none"
        ) {
            r.issues.push(Issue::err(
                "partition-fs",
                format!("filesystem {:?} is not in the plan allowlist", p.fs),
            ));
        }
        // Mount/filesystem agreement beyond the special
        // mounts checked below: a data mount carries a data
        // filesystem, never swap/none/fat.
        if matches!(
            p.mount.as_str(),
            "/boot" | "/var" | "/var/log" | "/tmp" | "/opt" | "/srv" | "/usr" | "/usr/local"
        ) && !matches!(p.fs.as_str(), "ext4" | "ext3" | "ext2" | "btrfs" | "xfs")
        {
            r.issues.push(Issue::err(
                "partition-fs",
                format!(
                    "partition {} mount {:?} filesystem {:?} do not agree",
                    p.number, p.mount, p.fs
                ),
            ));
        }
        let role_consistent = match p.mount.as_str() {
            "/boot/efi" => p.role == "esp",
            "swap" => p.role == "swap",
            "bios_grub" => p.role == "bios_grub",
            "/home" => p.role == "home",
            "/" => {
                if state.encrypt_root {
                    p.role == "luks"
                } else {
                    p.role == "root"
                }
            }
            _ => p.role == "root",
        };
        if !role_consistent {
            r.issues.push(Issue::err(
                "partition-role",
                format!(
                    "partition {} mount {:?} role {:?} do not agree (encrypt_root={})",
                    p.number, p.mount, p.role, state.encrypt_root
                ),
            ));
        }
        // Inner-filesystem placeholder exists exactly for a
        // LUKS root; present elsewhere (or missing there) the
        // fstab/GRUB UUID layers silently disagree.
        let inner_expected = state.encrypt_root && p.mount == "/";
        if inner_expected != p.inner_uuid_placeholder.is_some() {
            r.issues.push(Issue::err(
                "partition-uuid-layers",
                format!(
                    "partition {} ({}) inner UUID placeholder presence disagrees with the LUKS plan",
                    p.number, p.mount
                ),
            ));
        }
        for uuid in
            std::iter::once(p.uuid_placeholder.as_str()).chain(p.inner_uuid_placeholder.as_deref())
        {
            if !valid_uuid(uuid) {
                r.issues.push(Issue::err(
                    "partition-uuid",
                    format!(
                        "partition {} UUID placeholder {uuid:?} is malformed",
                        p.number
                    ),
                ));
            }
            if seen_uuids.contains(&uuid) {
                r.issues.push(Issue::err(
                    "duplicate-uuid",
                    format!("UUID placeholder {uuid} appears twice in the plan"),
                ));
            }
            seen_uuids.push(uuid);
        }
        // Format discipline for every mode, not just erase:
        // root/swap are always (re)created filesystems, an
        // ESP is formatted only when erase mode creates it,
        // a new home is formatted but a kept manual home may
        // not be, bios_grub never is.
        let required_format: Option<bool> = match p.mount.as_str() {
            "/" | "swap" => Some(true),
            "bios_grub" => Some(false),
            "/boot/efi" => Some(state.mode == PartitionMode::EraseDisk),
            "/home" if state.mode != PartitionMode::Manual => Some(true),
            _ => None,
        };
        if let Some(required) = required_format {
            if p.format != required {
                r.issues.push(Issue::err(
                    "partition-format",
                    format!(
                        "partition {} ({}) format={} but the plan rules require format={required}",
                        p.number, p.mount, p.format
                    ),
                ));
            }
        }
        if state.mode == PartitionMode::EraseDisk && p.start_mib.is_none() {
            r.issues.push(Issue::err(
                "partition-geometry",
                format!(
                    "erase-disk partition {} ({}) claims to be existing; erase mode creates every partition",
                    p.number, p.mount
                ),
            ));
        }
    }
    // Duplicate mounts / numbers.
    for (i, a) in parts.iter().enumerate() {
        for b in &parts[i + 1..] {
            if a.mount == b.mount {
                r.issues.push(Issue::err(
                    "duplicate-mount",
                    format!("mount point {} appears twice", a.mount),
                ));
            }
            if a.number == b.number {
                r.issues.push(Issue::err(
                    "duplicate-number",
                    format!("partition number {} appears twice", a.number),
                ));
            }
            if a.device_node == b.device_node {
                r.issues.push(Issue::err(
                    "duplicate-device",
                    format!(
                        "partition {} is selected for both {} and {}; selections must be distinct",
                        a.device_node, a.mount, b.mount
                    ),
                ));
            }
        }
    }
    // Root and ESP requirements.
    match parts.iter().find(|p| p.mount == "/") {
        None => r.issues.push(Issue::err(
            "no-root",
            "no root (/) partition in plan".into(),
        )),
        Some(root) => {
            if root.size_mib < MIN_INSTALL_GIB as u64 * MIB_PER_GIB {
                r.issues.push(Issue::err(
                    "root-too-small",
                    format!(
                        "root is {} MiB; minimum is {} GiB",
                        root.size_mib, MIN_INSTALL_GIB
                    ),
                ));
            }
            if !matches!(root.fs.as_str(), "ext4" | "btrfs") {
                r.issues.push(Issue::err(
                    "root-fs",
                    format!("root filesystem {:?} is not ext4/btrfs", root.fs),
                ));
            }
            if state.mode == PartitionMode::EraseDisk && !root.format {
                r.issues.push(Issue::err(
                    "root-not-formatted",
                    "erase-disk root must be formatted".into(),
                ));
            }
        }
    }
    if state.requirements.uefi {
        match parts.iter().find(|p| p.mount == "/boot/efi") {
            None => r.issues.push(Issue::err(
                "no-esp",
                "UEFI install has no EFI system partition".into(),
            )),
            Some(esp) => {
                if esp.size_mib < MIN_ESP_MIB {
                    r.issues.push(Issue::err(
                        "esp-too-small",
                        format!(
                            "EFI partition is {} MiB; minimum is {MIN_ESP_MIB} MiB",
                            esp.size_mib
                        ),
                    ));
                } else if esp.size_mib < RECOMMENDED_ESP_MIB {
                    r.issues.push(Issue::warn(
                        "esp-small",
                        format!(
                            "EFI partition is {} MiB; {RECOMMENDED_ESP_MIB} MiB+ recommended for kernel/firmware updates",
                            esp.size_mib
                        ),
                    ));
                }
                if !matches!(esp.fs.as_str(), "fat32" | "vfat") {
                    r.issues.push(Issue::err(
                        "esp-fs",
                        format!("EFI partition filesystem {:?} is not fat32", esp.fs),
                    ));
                }
                // Reformatting a shared ESP in alongside mode
                // would delete other systems' bootloaders.
                if state.mode == PartitionMode::Alongside && esp.format {
                    r.issues.push(Issue::err(
                        "esp-reformat-alongside",
                        "alongside mode must reuse, never reformat, the shared EFI partition"
                            .into(),
                    ));
                }
            }
        }
    }
    if state.requirements.uefi {
        if parts.iter().any(|p| p.mount == "bios_grub") {
            r.issues.push(Issue::err(
                "bios-grub-on-uefi",
                "UEFI plan contains a bios_grub partition; the ESP is the boot partition".into(),
            ));
        }
    } else {
        // BIOS+GPT: GRUB core.img needs a bios_grub (EF02)
        // partition; an ESP alone is unbootable here.
        match parts.iter().find(|p| p.mount == "bios_grub") {
            None => r.issues.push(Issue::err(
                "no-bios-grub",
                "BIOS install has no bios_grub (EF02) partition for GRUB core.img".into(),
            )),
            Some(bg) => {
                if bg.size_mib < 1 {
                    r.issues.push(Issue::err(
                        "bios-grub-too-small",
                        format!(
                            "bios_grub partition is {} MiB; minimum is 1 MiB",
                            bg.size_mib
                        ),
                    ));
                }
                if bg.fs != "none" {
                    r.issues.push(Issue::err(
                        "bios-grub-fs",
                        format!(
                            "bios_grub filesystem {:?} is not none; EF02 carries no filesystem",
                            bg.fs
                        ),
                    ));
                }
                if bg.format {
                    r.issues.push(Issue::err(
                        "bios-grub-format",
                        "bios_grub partition must never be formatted".into(),
                    ));
                }
            }
        }
        if parts.iter().any(|p| p.mount == "/boot/efi") {
            r.issues.push(Issue::err(
                "esp-on-bios",
                "BIOS plan contains an EFI system partition; firmware and layout disagree".into(),
            ));
        }
    }
    if let Some(home) = parts.iter().find(|p| p.mount == "/home") {
        if home.size_mib < MIB_PER_GIB {
            r.issues.push(Issue::err(
                "home-too-small",
                format!("home is {} MiB; minimum is 1024 MiB", home.size_mib),
            ));
        }
        if !matches!(home.fs.as_str(), "ext4" | "btrfs" | "xfs") {
            r.issues.push(Issue::err(
                "home-fs",
                format!("home filesystem {:?} is not ext4/btrfs/xfs", home.fs),
            ));
        }
    }
    if let Some(swap) = parts.iter().find(|p| p.mount == "swap") {
        if swap.fs != "swap" {
            r.issues.push(Issue::err(
                "swap-fs",
                format!("swap filesystem {:?} is not swap", swap.fs),
            ));
        }
        if swap.size_mib < 256 {
            r.issues.push(Issue::err(
                "swap-too-small",
                format!("swap is {} MiB; minimum is 256 MiB", swap.size_mib),
            ));
        }
    }
    // Geometry: alignment, overlap, disk bounds.
    let disk_mib = disk.size_gib as u64 * MIB_PER_GIB;
    let mut known: Vec<&DetailedPartition> =
        parts.iter().filter(|p| p.start_mib.is_some()).collect();
    known.sort_by_key(|p| p.start_mib.unwrap_or(0));
    for p in &known {
        let start = p.start_mib.unwrap_or(0);
        if start < GPT_HEAD_RESERVE_MIB {
            r.issues.push(Issue::err(
                "gpt-head",
                format!(
                    "{} starts at {start} MiB, inside the GPT head reserve",
                    p.device_node
                ),
            ));
        }
        if let Some(end) = p.end_mib() {
            if end > disk_mib.saturating_sub(GPT_TAIL_RESERVE_MIB) {
                // The final MiB holds the backup GPT in every
                // mode: a known-offset partition ending inside
                // it (alongside/manual included) would be
                // overwritten by / overwrite the backup table.
                r.issues.push(Issue::err(
                    "gpt-tail-reserve",
                    format!(
                        "{} ends at {end} MiB of {disk_mib} MiB; {GPT_TAIL_RESERVE_MIB} MiB must stay reserved for the backup GPT",
                        p.device_node
                    ),
                ));
            }
            if end > disk_mib {
                r.issues.push(Issue::err(
                    "beyond-disk",
                    format!(
                        "{} ends beyond the disk ({end} > {disk_mib} MiB)",
                        p.device_node
                    ),
                ));
            }
        }
    }
    for pair in known.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if let (Some(a_end), Some(b_start)) = (a.end_mib(), b.start_mib) {
            if a_end > b_start {
                r.issues.push(Issue::err(
                    "overlap",
                    format!(
                        "{} (ends {a_end} MiB) overlaps {} (starts {b_start} MiB)",
                        a.device_node, b.device_node
                    ),
                ));
            }
        }
    }
    let total_mib: u64 = parts
        .iter()
        .fold(0u64, |acc, p| acc.saturating_add(p.size_mib));
    if total_mib > disk_mib {
        r.issues.push(Issue::err(
            "plan-exceeds-disk",
            format!("planned {total_mib} MiB exceeds disk {disk_mib} MiB"),
        ));
    }
    if state.encrypt_root {
        r.issues.push(Issue::warn(
            "luks-boot",
            "LUKS root: GRUB cryptomount (luks2) unlocks /boot, initramfs cryptsetup unlocks via crypttab/cryptopts; passphrase is asked at boot and never stored in the plan"
                .into(),
        ));
    }
    if !parts.iter().any(|p| p.mount == "swap") {
        r.issues.push(Issue::warn(
            "no-swap",
            "no swap partition: hibernation will be unavailable".into(),
        ));
    }
    r
}

// ---------- locale / timezone / keyboard ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleProfile {
    pub language_label: String,
    pub locale: String,
    pub timezone_label: String,
    pub timezone: String,
    pub keyboard_label: String,
    pub keyboard: String,
}

impl LocaleProfile {
    pub fn from_state(state: &InstallerState) -> Self {
        let (language_label, locale) = LANGUAGES[state.language.min(LANGUAGES.len() - 1)];
        let (timezone_label, timezone) = TIMEZONES[state.timezone.min(TIMEZONES.len() - 1)];
        let (keyboard_label, keyboard) = KEYBOARDS[state.keyboard.min(KEYBOARDS.len() - 1)];
        Self {
            language_label: language_label.into(),
            locale: locale.into(),
            timezone_label: timezone_label.into(),
            timezone: timezone.into(),
            keyboard_label: keyboard_label.into(),
            keyboard: keyboard.into(),
        }
    }

    pub fn validate(&self) -> ValidationReport {
        let mut r = ValidationReport::default();
        if !valid_locale(&self.locale) {
            r.issues.push(Issue::err(
                "locale-format",
                format!("locale {:?} is not of the form ll_CC.UTF-8", self.locale),
            ));
        }
        if !valid_timezone(&self.timezone) {
            r.issues.push(Issue::err(
                "timezone-format",
                format!(
                    "time zone {:?} is not an IANA Area/City name",
                    self.timezone
                ),
            ));
        }
        if !valid_keyboard_code(&self.keyboard) {
            r.issues.push(Issue::err(
                "keyboard-format",
                format!(
                    "keyboard code {:?} is not a short XKB layout code",
                    self.keyboard
                ),
            ));
        }
        // Soft consistency hints only: people legitimately mix
        // language, zone and keyboard, so never block on these.
        let region = self.locale.get(3..5).unwrap_or("");
        let zone_country = match self.timezone.as_str() {
            "America/New_York" | "America/Chicago" | "America/Denver" | "America/Los_Angeles" => {
                Some("US")
            }
            "Europe/London" => Some("GB"),
            "Europe/Berlin" => Some("DE"),
            "Asia/Kolkata" => Some("IN"),
            "Asia/Tokyo" => Some("JP"),
            _ => None,
        };
        if let Some(country) = zone_country {
            if !region.is_empty() && region != country {
                r.issues.push(Issue::warn(
                    "locale-zone-mismatch",
                    format!(
                        "locale region {region} differs from time-zone country {country}; formats and clock may surprise"
                    ),
                ));
            }
        }
        r
    }
}

pub fn valid_locale(locale: &str) -> bool {
    // ll_CC.UTF-8 (language 2-3 lowercase, region 2 uppercase).
    let Some((lang_region, charset)) = locale.split_once('.') else {
        return false;
    };
    if charset != "UTF-8" {
        return false;
    }
    let Some((lang, region)) = lang_region.split_once('_') else {
        return false;
    };
    (2..=3).contains(&lang.len())
        && lang.chars().all(|c| c.is_ascii_lowercase())
        && region.len() == 2
        && region.chars().all(|c| c.is_ascii_uppercase())
}

pub fn valid_timezone(tz: &str) -> bool {
    // IANA names: Area/City[/Sub], letters, '_', '-', '+'.
    // Reject traversal / absolute paths outright: this string
    // becomes a symlink target under /usr/share/zoneinfo.
    if tz.is_empty() || tz.starts_with('/') || tz.contains("..") || tz.contains('\\') {
        return false;
    }
    let parts: Vec<&str> = tz.split('/').collect();
    (2..=3).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-' | '+'))
        })
}

pub fn valid_keyboard_code(code: &str) -> bool {
    (2..=3).contains(&code.len()) && code.chars().all(|c| c.is_ascii_lowercase())
}

// ---------- bootloader ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootloaderKind {
    GrubUefi,
    GrubBios,
    SystemdBoot,
}

impl BootloaderKind {
    pub fn label(self) -> &'static str {
        match self {
            BootloaderKind::GrubUefi => "GRUB (UEFI)",
            BootloaderKind::GrubBios => "GRUB (BIOS/GPT)",
            BootloaderKind::SystemdBoot => "systemd-boot (UEFI)",
        }
    }
    /// Default choice: GRUB on both firmwares (dual-boot and
    /// LUKS cryptodisk support); systemd-boot is generated as
    /// an alternative entry set on UEFI for comparison.
    pub fn for_state(state: &InstallerState) -> Self {
        if state.requirements.uefi {
            BootloaderKind::GrubUefi
        } else {
            BootloaderKind::GrubBios
        }
    }
}

pub fn valid_uuid(u: &str) -> bool {
    let groups: Vec<&str> = u.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Debian kernel paths are versioned (`/boot/vmlinuz-<ver>`,
/// `/boot/initrd.img-<ver>`); there is no guaranteed
/// `/vmlinuz` symlink on the target. The placeholder must be
/// replaced by the helper with the installed kernel version
/// read back from the target, never guessed.
pub const KERNEL_VERSION_PLACEHOLDER: &str = "CRABBY-KERNEL-VERSION";
pub const KERNEL_PATH_PLACEHOLDER: &str = "/boot/vmlinuz-CRABBY-KERNEL-VERSION";
pub const INITRD_PATH_PLACEHOLDER: &str = "/boot/initrd.img-CRABBY-KERNEL-VERSION";
/// Mapper name for the unlocked LUKS root (crypttab target).
pub const LUKS_MAPPER_NAME: &str = "crabby-root";

/// GRUB module that reads a root filesystem. ext4 is read by
/// GRUB's ext2 driver; btrfs/xfs have their own.
pub fn grub_fs_module(fs: &str) -> Option<&'static str> {
    match fs {
        "ext4" | "ext3" | "ext2" => Some("ext2"),
        "btrfs" => Some("btrfs"),
        "xfs" => Some("xfs"),
        "fat32" | "vfat" => Some("fat"),
        _ => None,
    }
}

/// Kernel command line built from validated tokens only. Any
/// value containing whitespace/control/quote/semicolon is
/// refused, so a hostile hostname/locale can never smuggle
/// extra kernel parameters into the generated config.
///
/// Exactly one `root=` token: the *inner* filesystem UUID.
/// LUKS unlock is Debian initramfs-tools form —
/// `cryptopts=target=...,source=UUID=<container>,luks` plus
/// `/etc/crypttab` — never Arch `cryptdevice=`, and never a
/// second `root=/dev/mapper/...` fighting the first.
pub fn kernel_cmdline(
    state: &InstallerState,
    parts: &[DetailedPartition],
) -> Result<String, String> {
    // Exactly one root: taking the first of two would seal a
    // command line for a different plan than the one shown.
    let mut roots = parts.iter().filter(|p| p.mount == "/");
    let root = roots
        .next()
        .ok_or("no root partition for kernel command line")?;
    if roots.next().is_some() {
        return Err("multiple root partitions for kernel command line".into());
    }
    if !valid_uuid(root.fs_uuid_placeholder()) || !valid_uuid(&root.uuid_placeholder) {
        return Err("root UUID placeholder is malformed".into());
    }
    if state.encrypt_root
        && (root.inner_uuid_placeholder.is_none()
            || root.inner_uuid_placeholder.as_deref() == Some(root.uuid_placeholder.as_str())
            || root.role != "luks")
    {
        return Err(
            "encrypted root has no inner-filesystem UUID placeholder distinct from the LUKS container"
                .into(),
        );
    }
    if !state.encrypt_root && (root.inner_uuid_placeholder.is_some() || root.role == "luks") {
        return Err(
            "unencrypted plan carries LUKS root layers; refusing a command line that \
             points at an inner filesystem nothing unlocks"
                .into(),
        );
    }
    let mut tokens = vec![
        format!("root=UUID={}", root.fs_uuid_placeholder()),
        "ro".to_string(),
        "quiet".to_string(),
        "splash".to_string(),
    ];
    if state.encrypt_root {
        tokens.push(format!(
            "cryptopts=target={LUKS_MAPPER_NAME},source=UUID={},luks",
            root.uuid_placeholder
        ));
    }
    let mut swaps = parts.iter().filter(|p| p.mount == "swap");
    if let Some(swap) = swaps.next() {
        if swaps.next().is_some() {
            return Err("multiple swap partitions for kernel command line".into());
        }
        // A malformed swap UUID must refuse, not silently
        // drop resume= and seal a plan without hibernation.
        if !valid_uuid(&swap.uuid_placeholder) || swap.inner_uuid_placeholder.is_some() {
            return Err("swap UUID placeholder is malformed".into());
        }
        tokens.push(format!("resume=UUID={}", swap.uuid_placeholder));
    }
    let profile = LocaleProfile::from_state(state);
    for (key, value) in [
        ("locale", profile.locale.as_str()),
        ("keyboard", profile.keyboard.as_str()),
    ] {
        if value.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | ';' | '`' | '$')
        }) {
            return Err(format!(
                "{key} value {value:?} is unsafe for a kernel command line"
            ));
        }
    }
    tokens.push(format!("crabby.locale={}", profile.locale));
    tokens.push(format!("crabby.keyboard={}", profile.keyboard));
    Ok(tokens.join(" "))
}

/// `/etc/crypttab` for the LUKS root (Debian form). The
/// container UUID is the placeholder the helper replaces
/// after `cryptsetup luksFormat`; no key file, passphrase at
/// boot. `None` for an unencrypted plan.
pub fn crypttab(state: &InstallerState, parts: &[DetailedPartition]) -> Option<String> {
    if !state.encrypt_root {
        return None;
    }
    let mut roots = parts.iter().filter(|p| p.mount == "/");
    let root = roots.next()?;
    // The container UUID is interpolated raw into crypttab:
    // anything but a well-formed UUID (a newline would forge
    // a second entry, e.g. with a key file) refuses, as do a
    // duplicate root and a non-LUKS role.
    if roots.next().is_some()
        || root.role != "luks"
        || !valid_uuid(&root.uuid_placeholder)
        || root
            .inner_uuid_placeholder
            .as_deref()
            .is_none_or(|inner| !valid_uuid(inner) || inner == root.uuid_placeholder)
    {
        return None;
    }
    Some(format!(
        "# /etc/crypttab - generated plan text (dry run); placeholder container UUID\n\
         {LUKS_MAPPER_NAME} UUID={} none luks\n",
        root.uuid_placeholder
    ))
}

/// cryptsetup-initramfs conf-hook forcing cryptsetup into
/// the initramfs, without which the LUKS root cannot unlock
/// before switch-root. `None` for an unencrypted plan.
pub fn cryptsetup_initramfs_conf_hook(state: &InstallerState) -> Option<String> {
    if !state.encrypt_root {
        return None;
    }
    Some(
        "# /etc/cryptsetup-initramfs/conf-hook - generated plan text (dry run)\n\
         # Force cryptsetup + the crypttab entry into the initramfs.\n\
         CRYPTSETUP=y\n"
            .into(),
    )
}

pub fn grub_cfg(state: &InstallerState, parts: &[DetailedPartition]) -> Result<String, String> {
    let cmdline = kernel_cmdline(state, parts)?;
    let root = parts
        .iter()
        .find(|p| p.mount == "/")
        .ok_or("no root partition for GRUB config")?;
    let fs_module = grub_fs_module(&root.fs)
        .ok_or_else(|| format!("no GRUB module known for root filesystem {:?}", root.fs))?;
    let mut out = String::from(
        "# Generated by Crabby Installer (dry-run plan text; not written to disk)\n\
         # Placeholder UUIDs and kernel version must be replaced after formatting\n\
         # with the values read back from the target (container vs inner fs vs ESP\n\
         # UUIDs are distinct layers and must stay distinct).\n\
         set default=0\n\
         set timeout=5\n\
         insmod part_gpt\n",
    );
    if state.encrypt_root {
        // /boot lives on the encrypted root: GRUB itself must
        // unlock LUKS2 before it can read kernel/initrd.
        out.push_str(
            "insmod cryptodisk\n\
             insmod luks2\n\
             insmod gcry_rijndael\n\
             insmod gcry_sha256\n",
        );
        out.push_str(&format!(
            "cryptomount -u {}\n",
            root.uuid_placeholder.replace('-', "")
        ));
    }
    out.push_str(&format!("insmod {fs_module}\n"));
    // Search by inner filesystem UUID (post-unlock on LUKS).
    out.push_str(&format!(
        "search --no-floppy --fs-uuid --set=root {}\n",
        root.fs_uuid_placeholder()
    ));
    // Recovery entry carries the identical unlock/root tokens
    // (parity): a recovery boot that cannot unlock LUKS is
    // not a recovery path.
    out.push_str(&format!(
        "menuentry \"Crabby Linux\" {{\n\
         \x20   linux {KERNEL_PATH_PLACEHOLDER} {cmdline}\n\
         \x20   initrd {INITRD_PATH_PLACEHOLDER}\n\
         }}\n\
         menuentry \"Crabby Linux (recovery)\" {{\n\
         \x20   linux {KERNEL_PATH_PLACEHOLDER} {cmdline} single\n\
         \x20   initrd {INITRD_PATH_PLACEHOLDER}\n\
         }}\n"
    ));
    Ok(out)
}

pub fn grub_default(state: &InstallerState, parts: &[DetailedPartition]) -> Result<String, String> {
    let cmdline = kernel_cmdline(state, parts)?;
    let cryptodisk = if state.encrypt_root {
        "# /boot is on the LUKS root: GRUB must unlock it (cryptomount).\n\
         GRUB_ENABLE_CRYPTODISK=y\n"
    } else {
        ""
    };
    Ok(format!(
        "# /etc/default/grub - generated plan text (dry run)\n\
         # Placeholder UUIDs/kernel version are substituted by the helper;\n\
         # grub-mkconfig must not add a second root= token.\n\
         GRUB_DEFAULT=0\n\
         GRUB_TIMEOUT=5\n\
         GRUB_DISTRIBUTOR=\"Crabby\"\n\
         GRUB_CMDLINE_LINUX_DEFAULT=\"{cmdline}\"\n\
         GRUB_CMDLINE_LINUX=\"\"\n\
         {cryptodisk}\
         # Dual-boot probing stays off until the user opts in:\n\
         GRUB_DISABLE_OS_PROBER=true\n"
    ))
}

pub fn systemd_boot_files(
    state: &InstallerState,
    parts: &[DetailedPartition],
) -> Result<Vec<ConfigFile>, String> {
    let cmdline = kernel_cmdline(state, parts)?;
    Ok(vec![
        ConfigFile {
            path: "EFI/loader/loader.conf".into(),
            mode: "0644",
            content: "# Generated plan text (dry run)\ndefault crabby.conf\ntimeout 5\nconsole-mode max\neditor no\n".into(),
        },
        ConfigFile {
            path: "EFI/loader/entries/crabby.conf".into(),
            mode: "0644",
            // systemd-boot reads the kernel from the ESP: the
            // helper copies the versioned Debian kernel/initrd
            // there; the placeholder version is substituted
            // then. LUKS unlock still happens in the initramfs
            // via cryptopts/crypttab.
            content: format!(
                "# Kernel/initrd copies on the ESP; version placeholder substituted by helper\n\
                 title Crabby Linux\nlinux /vmlinuz-{KERNEL_VERSION_PLACEHOLDER}\ninitrd /initrd.img-{KERNEL_VERSION_PLACEHOLDER}\noptions {cmdline}\n"
            ),
        },
    ])
}

/// The efibootmgr invocation a helper *would* run, as an argv
/// vector (never a shell string, never executed here).
pub fn efibootmgr_argv(state: &InstallerState, parts: &[DetailedPartition]) -> Option<Vec<String>> {
    if !state.requirements.uefi {
        return None;
    }
    let disk = state.selected_disk()?;
    let mut esps = parts.iter().filter(|p| p.mount == "/boot/efi");
    let esp = esps.next()?;
    // The disk node and partition number become argv for a
    // privileged tool: refuse a duplicate ESP, an out-of-GPT
    // number, a device node that is not this disk's
    // partition, a non-ESP filesystem, or a too-small ESP
    // rather than emitting a plausible-looking invocation.
    if esps.next().is_some()
        || !(1..=128).contains(&esp.number)
        || esp.role != "esp"
        || !matches!(esp.fs.as_str(), "fat32" | "vfat")
        || esp.size_mib < MIN_ESP_MIB
        || esp.device_node != partition_node(&disk.device, esp.number)
        || !disk.device.starts_with("/dev/")
        || disk.device.len() > 128
        || !disk.device[5..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(vec![
        "efibootmgr".into(),
        "--create".into(),
        "--disk".into(),
        disk.device.clone(),
        "--part".into(),
        esp.number.to_string(),
        "--label".into(),
        "Crabby Linux".into(),
        "--loader".into(),
        "\\EFI\\crabby\\grubx64.efi".into(),
    ])
}

/// Re-validate generated bootloader text before it could ever
/// be handed to a helper: balanced braces, a boot entry, a
/// versioned kernel + initrd line, exactly one `root=` per
/// kernel line, Debian cryptopts (never Arch cryptdevice).
/// Non-comment, non-empty lines, trimmed. Presence checks
/// must scan these, never `text.contains`: a comment carrying
/// `insmod part_gpt` / `title Crabby Linux` / `root=UUID=...`
/// is not boot configuration, and prefix spoofs
/// (`insmod part_gpt_evil`) contain the required substring
/// while loading a different module.
fn real_boot_lines(text: &str) -> Vec<&str> {
    // ASCII space/tab indentation only (what the generator
    // emits): Unicode trim laundered NBSP-indented lines
    // GRUB/systemd-boot read as different tokens.
    text.split('\n')
        .map(|l| l.trim_matches([' ', '\t']))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Kernel/initrd version suffix as Debian spells it
/// (`6.12.41+deb13-amd64`, or the placeholder): no path
/// separators, traversal, quotes or format chars.
fn valid_kernel_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && !v.starts_with(['.', '-'])
        && !v.contains("..")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

pub fn validate_bootloader_text(kind: BootloaderKind, text: &str) -> ValidationReport {
    let mut r = ValidationReport::default();
    // Generated bootloader text is a few hundred bytes. An
    // oversized input refuses as one bounded issue instead of
    // an unbounded Vec of per-line errors copying hostile lines.
    if text.len() > 65_536 {
        r.issues.push(Issue::err(
            "boot-oversized",
            "bootloader config exceeds 65536 bytes; refusing".into(),
        ));
        return r;
    }
    // Generated bootloader text is plain ASCII, LF lines.
    // CR, NBSP/Unicode whitespace and bidi/format chars are
    // token content to GRUB/systemd-boot, never separators:
    // a validator splitting on them certifies a different
    // config than the bootloader reads.
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || (c.is_whitespace() && !c.is_ascii_whitespace())
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{00ad}')
    }) {
        r.issues.push(Issue::err(
            "boot-encoding",
            "bootloader config contains CR, non-ASCII whitespace or format characters".into(),
        ));
        return r;
    }
    let real = real_boot_lines(text);
    let has_exact = |line: &str| real.iter().any(|l| *l == line);
    // Versioned kernel/initrd path: the version suffix must be
    // a non-empty token, not the bare `vmlinuz-` prefix.
    let has_versioned = |prefix: &str| {
        real.iter().any(|l| {
            l.strip_prefix(prefix).is_some_and(|rest| {
                rest.split_ascii_whitespace()
                    .next()
                    .is_some_and(|v| !v.is_empty())
                    && !rest.starts_with(char::is_whitespace)
            })
        })
    };
    let opens = real.iter().filter(|l| l.ends_with('{')).count();
    let closes = real.iter().filter(|l| **l == "}").count();
    if opens != closes {
        r.issues.push(Issue::err(
            "boot-braces",
            format!("unbalanced braces in bootloader config ({opens} open, {closes} close)"),
        ));
    }
    let kernel_tokens: Vec<&str> = real
        .iter()
        .filter(|l| l.starts_with("linux ") || l.starts_with("options "))
        .flat_map(|l| l.split_ascii_whitespace())
        .collect();
    if kernel_tokens.iter().any(|t| t.starts_with("cryptdevice=")) {
        r.issues.push(Issue::err(
            "boot-cryptdevice",
            "cryptdevice= is Arch initramfs syntax; Debian uses cryptopts= + /etc/crypttab".into(),
        ));
    }
    for trimmed in real.iter().filter(|l| {
        (kind != BootloaderKind::SystemdBoot && l.starts_with("linux "))
            || l.starts_with("options ")
    }) {
        let roots = trimmed
            .split_ascii_whitespace()
            .filter(|t| t.starts_with("root="))
            .count();
        if roots != 1 {
            r.issues.push(Issue::err(
                "boot-root-count",
                format!("kernel line has {roots} root= tokens; exactly one is required"),
            ));
        }
    }
    // Line allowlist: presence checks alone let an extra
    // directive (a second menuentry, chainloader, password,
    // set superusers...) ride along in otherwise-valid text.
    // Only lines the generator emits may appear.
    let count_prefix = |prefix: &str| real.iter().filter(|l| l.starts_with(prefix)).count();
    let mut unknown_lines = 0usize;
    for trimmed in &real {
        let trimmed = *trimmed;
        let allowed = match kind {
            BootloaderKind::GrubUefi | BootloaderKind::GrubBios => {
                // Exact generated vocabulary, not prefixes:
                // `insmod evil_module`, `set default=1` and a
                // search for some other filesystem all carried
                // an allowed prefix before.
                trimmed == "}"
                    || trimmed == "set default=0"
                    || trimmed == "set timeout=5"
                    || trimmed == "menuentry \"Crabby Linux\" {"
                    || trimmed == "menuentry \"Crabby Linux (recovery)\" {"
                    || [
                        "part_gpt",
                        "ext2",
                        "btrfs",
                        "xfs",
                        "fat",
                        "cryptodisk",
                        "luks2",
                        "gcry_rijndael",
                        "gcry_sha256",
                    ]
                    .iter()
                    .any(|m| trimmed == format!("insmod {m}"))
                    || trimmed
                        .strip_prefix("cryptomount -u ")
                        .is_some_and(|a| a.len() == 32 && a.bytes().all(|b| b.is_ascii_hexdigit()))
                    || trimmed
                        .strip_prefix("search --no-floppy --fs-uuid --set=root ")
                        .is_some_and(valid_uuid)
                    || trimmed.starts_with("linux /boot/vmlinuz-")
                    || trimmed.starts_with("initrd /boot/initrd.img-")
            }
            BootloaderKind::SystemdBoot => {
                trimmed == "title Crabby Linux"
                    || trimmed == "default crabby.conf"
                    || trimmed == "timeout 5"
                    || trimmed == "console-mode max"
                    || trimmed == "editor no"
                    || trimmed.starts_with("linux /vmlinuz-")
                    || trimmed.starts_with("initrd /initrd.img-")
                    || trimmed.starts_with("options ")
            }
        };
        // Shell/GRUB metacharacters have no place in any
        // generated line (the menuentry braces are the one
        // exception, already shape-checked above).
        let metachars = trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, ';' | '$' | '`' | '|' | '&' | '<' | '>'));
        if !allowed || metachars {
            unknown_lines += 1;
            // Bounded report: first few offending lines (each
            // truncated), then a count — never one copied
            // hostile line per issue without limit.
            if unknown_lines <= 16 {
                let shown: String = trimmed.chars().take(120).collect();
                r.issues.push(Issue::err(
                    "boot-unknown-line",
                    format!("bootloader config line {shown:?} is not generated-config vocabulary"),
                ));
            }
        }
    }
    if unknown_lines > 16 {
        r.issues.push(Issue::err(
            "boot-unknown-line",
            format!("{unknown_lines} bootloader config lines are not generated-config vocabulary (truncated)"),
        ));
    }
    match kind {
        BootloaderKind::GrubUefi | BootloaderKind::GrubBios => {
            if count_prefix("menuentry ") != 2
                || count_prefix("linux ") != 2
                || count_prefix("initrd ") != 2
            {
                r.issues.push(Issue::err(
                    "boot-entry-count",
                    "GRUB config must carry exactly the main and recovery entries".into(),
                ));
            }
            if !has_exact("menuentry \"Crabby Linux\" {")
                || !has_exact("menuentry \"Crabby Linux (recovery)\" {")
            {
                r.issues.push(Issue::err(
                    "boot-entry",
                    "GRUB config has no Crabby Linux menuentry".into(),
                ));
            }
            if !has_versioned("linux /boot/vmlinuz-") {
                r.issues.push(Issue::err(
                    "boot-kernel",
                    "GRUB config has no linux /boot/vmlinuz-<version> line (Debian versioned path)"
                        .into(),
                ));
            }
            if !has_versioned("initrd /boot/initrd.img-") {
                r.issues.push(Issue::err(
                    "boot-initrd",
                    "GRUB config has no initrd /boot/initrd.img-<version> line".into(),
                ));
            }
            if !has_exact("insmod part_gpt") {
                r.issues.push(Issue::err(
                    "boot-part-gpt",
                    "GRUB config does not insmod part_gpt for a GPT disk".into(),
                ));
            }
        }
        BootloaderKind::SystemdBoot => {
            // Exactly one of each entry line: a missing
            // initrd/options line is an unbootable entry, not
            // a partial pass (loader.conf lines default/timeout/
            // console-mode/editor stay optional here).
            if count_prefix("title ") != 1
                || count_prefix("linux ") != 1
                || count_prefix("initrd ") != 1
                || count_prefix("options ") != 1
            {
                r.issues.push(Issue::err(
                    "boot-entry-count",
                    "systemd-boot entry must carry exactly one title/linux/initrd/options line"
                        .into(),
                ));
            }
            if !has_exact("title Crabby Linux") {
                r.issues.push(Issue::err(
                    "boot-entry",
                    "systemd-boot entry lacks the Crabby Linux title".into(),
                ));
            }
            if !has_versioned("linux /vmlinuz-") {
                r.issues.push(Issue::err(
                    "boot-kernel",
                    "systemd-boot entry has no versioned linux /vmlinuz-<version> line".into(),
                ));
            }
            if !has_versioned("initrd /initrd.img-") {
                r.issues.push(Issue::err(
                    "boot-initrd",
                    "systemd-boot entry has no versioned initrd /initrd.img-<version> line".into(),
                ));
            }
        }
    }
    // root= must be a kernel-line token naming a real UUID;
    // a comment, or bare `root=UUID=`, proves nothing.
    if !kernel_tokens
        .iter()
        .any(|t| t.strip_prefix("root=UUID=").is_some_and(valid_uuid))
    {
        r.issues.push(Issue::err(
            "boot-root",
            "bootloader config has no root=UUID=<uuid> kernel parameter".into(),
        ));
    }
    if kernel_tokens.iter().any(|t| {
        t.starts_with("root=/dev/sd")
            || t.starts_with("root=/dev/nvme")
            || t.starts_with("root=/dev/mapper/")
    }) {
        r.issues.push(Issue::err(
            "boot-root-device",
            "root must be the inner filesystem UUID, never a device/mapper node".into(),
        ));
    }
    // ---- strict structure, kernel-param vocabulary, parity ----
    // Presence/prefix checks alone let `init=/bin/sh` ride the
    // kernel line, a nested/empty menuentry satisfy counts,
    // entries boot different roots/kernels, and the recovery
    // entry lose (or the main entry gain) `single`.
    let grub = kind != BootloaderKind::SystemdBoot;
    let mut structure_ok = true;
    if grub {
        // Preamble (set/insmod/cryptomount/search), then main
        // entry {linux, initrd}, then recovery {linux, initrd},
        // nothing else, in generated order.
        let mut i = 0usize;
        while i < real.len()
            && (real[i].starts_with("set ")
                || real[i].starts_with("insmod ")
                || real[i].starts_with("cryptomount ")
                || real[i].starts_with("search "))
        {
            i += 1;
        }
        let expect = [
            "menuentry \"Crabby Linux\" {",
            "linux ",
            "initrd ",
            "}",
            "menuentry \"Crabby Linux (recovery)\" {",
            "linux ",
            "initrd ",
            "}",
        ];
        if real.len() - i != expect.len()
            || expect.iter().enumerate().any(|(j, e)| {
                if e.ends_with(' ') {
                    !real[i + j].starts_with(e)
                } else {
                    real[i + j] != *e
                }
            })
        {
            structure_ok = false;
        }
        for line in ["set default=0", "set timeout=5", "insmod part_gpt"] {
            if real.iter().filter(|l| **l == line).count() != 1 {
                structure_ok = false;
            }
        }
        // Exactly one filesystem module, each module once,
        // exactly one search, at most one cryptomount.
        let fs_modules = ["ext2", "btrfs", "xfs", "fat"]
            .iter()
            .filter(|m| has_exact(&format!("insmod {m}")))
            .count();
        let mut seen_lines: Vec<&str> = Vec::new();
        for l in &real {
            if (l.starts_with("insmod ")
                || l.starts_with("set ")
                || l.starts_with("search ")
                || l.starts_with("cryptomount "))
                && seen_lines.contains(l)
            {
                structure_ok = false;
            }
            seen_lines.push(l);
        }
        if fs_modules != 1 || count_prefix("search ") != 1 || count_prefix("cryptomount ") > 1 {
            structure_ok = false;
        }
    } else {
        // Optional loader.conf lines first, then the entry in
        // generated order, nothing after.
        let mut i = 0usize;
        while i < real.len()
            && ["default ", "timeout ", "console-mode ", "editor "]
                .iter()
                .any(|p| real[i].starts_with(p))
        {
            i += 1;
        }
        let expect = ["title Crabby Linux", "linux ", "initrd ", "options "];
        if real.len() - i != expect.len()
            || expect.iter().enumerate().any(|(j, e)| {
                if e.ends_with(' ') {
                    !real[i + j].starts_with(e)
                } else {
                    real[i + j] != *e
                }
            })
            || ["default ", "timeout ", "console-mode ", "editor "]
                .iter()
                .any(|p| count_prefix(p) > 1)
        {
            structure_ok = false;
        }
    }
    if !structure_ok {
        r.issues.push(Issue::err(
            "boot-structure",
            "bootloader config is not the generated preamble/entry structure".into(),
        ));
    }
    // Kernel/initrd versions: well-formed and identical
    // everywhere (a mismatched initrd is an unbootable entry).
    let mut versions: Vec<&str> = Vec::new();
    for l in &real {
        for prefix in [
            "linux /boot/vmlinuz-",
            "initrd /boot/initrd.img-",
            "linux /vmlinuz-",
            "initrd /initrd.img-",
        ] {
            if let Some(rest) = l.strip_prefix(prefix) {
                versions.push(rest.split_ascii_whitespace().next().unwrap_or(""));
            }
        }
    }
    if versions.is_empty()
        || versions.iter().any(|v| !valid_kernel_version(v))
        || versions.windows(2).any(|w| w[0] != w[1])
    {
        r.issues.push(Issue::err(
            "boot-version",
            "kernel/initrd versions are malformed or do not match".into(),
        ));
    }
    // Kernel parameters: exact generated vocabulary in
    // generated order. Anything else (`init=`, `systemd.unit=`,
    // persistence params, a second root) refuses.
    // GRUB carries params on the linux line; systemd-boot
    // on the options line (its linux line is the path only,
    // and params there would be a second, divergent set).
    if !grub
        && real
            .iter()
            .filter(|l| l.starts_with("linux "))
            .any(|l| l.split_ascii_whitespace().count() != 2)
    {
        r.issues.push(Issue::err(
            "boot-kernel-param",
            "systemd-boot linux line must carry the kernel path only".into(),
        ));
    }
    let kernel_lines: Vec<&str> = real
        .iter()
        .filter(|l| (grub && l.starts_with("linux ")) || l.starts_with("options "))
        .copied()
        .collect();
    let mut root_uuids: Vec<&str> = Vec::new();
    let mut cryptopts_seen: Vec<bool> = Vec::new();
    for (idx, line) in kernel_lines.iter().enumerate() {
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        let params: &[&str] = if line.starts_with("linux ") {
            tokens.get(2..).unwrap_or(&[])
        } else {
            tokens.get(1..).unwrap_or(&[])
        };
        let recovery = grub && idx == 1;
        let mut order: Vec<usize> = Vec::new();
        let mut counts = [0usize; 9];
        for param in params {
            let (slot, ok) = if let Some(u) = param.strip_prefix("root=UUID=") {
                root_uuids.push(u);
                (0, valid_uuid(u))
            } else if *param == "ro" {
                (1, true)
            } else if *param == "quiet" {
                (2, true)
            } else if *param == "splash" {
                (3, true)
            } else if let Some(rest) =
                param.strip_prefix("cryptopts=target=crabby-root,source=UUID=")
            {
                let ok = rest
                    .strip_suffix(",luks")
                    .is_some_and(|u| valid_uuid(u) && !root_uuids.contains(&u));
                (4, ok)
            } else if let Some(u) = param.strip_prefix("resume=UUID=") {
                (5, valid_uuid(u) && !root_uuids.contains(&u))
            } else if let Some(v) = param.strip_prefix("crabby.locale=") {
                (6, valid_locale(v))
            } else if let Some(v) = param.strip_prefix("crabby.keyboard=") {
                (7, valid_keyboard_code(v))
            } else if *param == "single" {
                (8, recovery)
            } else {
                (9, false)
            };
            if slot == 9 || !ok {
                r.issues.push(Issue::err(
                    "boot-kernel-param",
                    format!("kernel parameter {param:?} is not generated-config vocabulary"),
                ));
            } else {
                counts[slot] += 1;
                order.push(slot);
            }
        }
        cryptopts_seen.push(counts[4] == 1);
        let required_ok = counts[0] == 1
            && counts[1] == 1
            && counts[2] == 1
            && counts[3] == 1
            && counts[4] <= 1
            && counts[5] <= 1
            && counts[6] == 1
            && counts[7] == 1
            && counts[8] == usize::from(recovery)
            && order.windows(2).all(|w| w[0] < w[1]);
        if !required_ok {
            r.issues.push(Issue::err(
                "boot-kernel-param",
                "kernel line does not carry the generated parameters exactly once in order".into(),
            ));
        }
    }
    // Root parity: every entry boots the same root, and the
    // GRUB search target is that root.
    if root_uuids.windows(2).any(|w| w[0] != w[1]) {
        r.issues.push(Issue::err(
            "boot-parity",
            "boot entries do not agree on the root UUID".into(),
        ));
    }
    if grub {
        if let Some(root) = root_uuids.first() {
            if !has_exact(&format!("search --no-floppy --fs-uuid --set=root {root}")) {
                r.issues.push(Issue::err(
                    "boot-parity",
                    "GRUB search target is not the kernel root UUID".into(),
                ));
            }
            // cryptomount unlocks the container, never the
            // inner filesystem layer.
            let root_dashless = root.replace('-', "");
            if real.iter().any(|l| {
                l.strip_prefix("cryptomount -u ")
                    .is_some_and(|a| a.eq_ignore_ascii_case(&root_dashless))
            }) {
                r.issues.push(Issue::err(
                    "boot-parity",
                    "cryptomount target is the inner root UUID, not the LUKS container".into(),
                ));
            }
        }
        // LUKS all-or-none: unlock modules + cryptomount iff
        // every kernel line carries cryptopts.
        let luks_modules = ["cryptodisk", "luks2", "gcry_rijndael", "gcry_sha256"]
            .iter()
            .filter(|m| has_exact(&format!("insmod {m}")))
            .count();
        let unlock = cryptopts_seen.iter().all(|c| *c) && !cryptopts_seen.is_empty();
        let partial = cryptopts_seen.iter().any(|c| *c) && !unlock;
        if partial
            || (unlock && (luks_modules != 4 || count_prefix("cryptomount ") != 1))
            || (!unlock && (luks_modules != 0 || count_prefix("cryptomount ") != 0))
        {
            r.issues.push(Issue::err(
                "boot-luks-parity",
                "LUKS unlock configuration is partial or inconsistent".into(),
            ));
        }
    } else if cryptopts_seen.iter().any(|c| *c) != cryptopts_seen.iter().all(|c| *c) {
        r.issues.push(Issue::err(
            "boot-luks-parity",
            "LUKS unlock configuration is partial".into(),
        ));
    }
    r
}

/// Plan-aware bootloader validation: module/filesystem match,
/// firmware match, and LUKS unlock parity between the main
/// and recovery entries.
pub fn validate_bootloader_text_for(
    state: &InstallerState,
    parts: &[DetailedPartition],
    text: &str,
) -> ValidationReport {
    let kind = BootloaderKind::for_state(state);
    let mut r = validate_bootloader_text(kind, text);
    if r.issues.iter().any(|i| i.code == "boot-oversized") {
        return r;
    }
    // Presence is real lines/tokens only, as in
    // validate_bootloader_text: comments and prefix spoofs
    // (`insmod ext2_evil`) must not satisfy or trigger checks.
    // Generated bootloader text is plain ASCII, LF lines.
    // CR, NBSP/Unicode whitespace and bidi/format chars are
    // token content to GRUB/systemd-boot, never separators:
    // a validator splitting on them certifies a different
    // config than the bootloader reads.
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t'))
            || (c.is_whitespace() && !c.is_ascii_whitespace())
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{00ad}')
    }) {
        r.issues.push(Issue::err(
            "boot-encoding",
            "bootloader config contains CR, non-ASCII whitespace or format characters".into(),
        ));
        return r;
    }
    let real = real_boot_lines(text);
    let has_exact = |line: &str| real.iter().any(|l| *l == line);
    let kernel_tokens: Vec<&str> = real
        .iter()
        .filter(|l| l.starts_with("linux ") || l.starts_with("options "))
        .flat_map(|l| l.split_ascii_whitespace())
        .collect();
    let Some(root) = parts.iter().find(|p| p.mount == "/") else {
        r.issues
            .push(Issue::err("no-root", "no root partition".into()));
        return r;
    };
    if let Some(module) = grub_fs_module(&root.fs) {
        if !has_exact(&format!("insmod {module}")) {
            r.issues.push(Issue::err(
                "boot-fs-module",
                format!(
                    "GRUB config does not insmod {module}, needed to read the {} root",
                    root.fs
                ),
            ));
        }
        // A wrong-fs module alongside is how a btrfs root ends
        // up with only the ext2 driver loaded.
        for other in ["ext2", "btrfs", "xfs"] {
            if other != module && has_exact(&format!("insmod {other}")) {
                r.issues.push(Issue::err(
                    "boot-fs-module",
                    format!(
                        "GRUB config insmods {other} but the root filesystem is {} ({module})",
                        root.fs
                    ),
                ));
            }
        }
    }
    if state.requirements.uefi && !parts.iter().any(|p| p.mount == "/boot/efi") {
        r.issues.push(Issue::err(
            "boot-firmware-mismatch",
            "UEFI bootloader but the plan has no ESP".into(),
        ));
    }
    if !state.requirements.uefi && !parts.iter().any(|p| p.mount == "bios_grub") {
        r.issues.push(Issue::err(
            "boot-firmware-mismatch",
            "BIOS bootloader but the plan has no bios_grub (EF02) partition".into(),
        ));
    }
    if state.encrypt_root {
        for (needle, code, message) in [
            (
                "insmod luks2",
                "boot-luks-module",
                "encrypted root: GRUB config does not insmod luks2",
            ),
            (
                "insmod cryptodisk",
                "boot-luks-module",
                "encrypted root: GRUB config does not insmod cryptodisk",
            ),
            (
                "cryptomount -u ",
                "boot-cryptomount",
                "encrypted root: GRUB config never cryptomounts the LUKS container",
            ),
            (
                "cryptopts=target=",
                "boot-cryptopts",
                "encrypted root: kernel line has no Debian cryptopts= unlock token",
            ),
        ] {
            // insmod needles are whole lines; cryptomount
            // needs a non-empty UUID argument on its line;
            // cryptopts must be a kernel-line token.
            let present = if needle.starts_with("insmod ") {
                has_exact(needle)
            } else if needle.starts_with("cryptomount") {
                real.iter().any(|l| {
                    l.strip_prefix(needle).is_some_and(|arg| {
                        arg.len() == 32 && arg.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                })
            } else {
                kernel_tokens.iter().any(|t| t.starts_with(needle))
            };
            if !present {
                r.issues.push(Issue::err(code, message.into()));
            }
        }
        if root.inner_uuid_placeholder.as_deref() == Some(root.uuid_placeholder.as_str()) {
            r.issues.push(Issue::err(
                "boot-uuid-layers",
                "LUKS container and inner filesystem UUID placeholders are identical".into(),
            ));
        }
        // Recovery parity: every linux line must carry the
        // same cryptopts unlock token as the main entry.
        let cryptopts: Vec<&str> = real
            .iter()
            .filter(|l| l.starts_with("linux "))
            .filter_map(|l| {
                l.split_ascii_whitespace()
                    .find(|t| t.starts_with("cryptopts="))
            })
            .collect();
        let linux_lines = real.iter().filter(|l| l.starts_with("linux ")).count();
        if cryptopts.len() != linux_lines || cryptopts.windows(2).any(|w| w[0] != w[1]) {
            r.issues.push(Issue::err(
                "boot-recovery-parity",
                "recovery entry does not carry the same LUKS unlock token as the main entry".into(),
            ));
        }
    } else if real.iter().any(|l| l.starts_with("cryptomount"))
        || kernel_tokens.iter().any(|t| t.starts_with("cryptopts="))
    {
        r.issues.push(Issue::err(
            "boot-luks-unexpected",
            "unencrypted plan carries LUKS unlock configuration".into(),
        ));
    }
    r
}

// ---------- generated config bundle ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFile {
    pub path: String,
    pub mode: &'static str,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConfigBundle {
    pub files: Vec<ConfigFile>,
    pub partitions: Vec<DetailedPartition>,
    pub bootloader: BootloaderKind,
    pub efibootmgr_argv: Option<Vec<String>>,
    pub report: ValidationReport,
}

fn fstab(parts: &[DetailedPartition], root_fs: RootFs) -> String {
    let mut out = String::from(
        "# /etc/fstab - generated plan text (dry run); placeholder UUIDs\n\
         # <file system> <mount point> <type> <options> <dump> <pass>\n",
    );
    for p in parts {
        if p.mount == "bios_grub" {
            continue; // EF02: no filesystem, never mounted
        }
        let (mount, fs, options, pass) = match p.mount.as_str() {
            "/" => ("/", root_fs.label(), "defaults,noatime", 1),
            "/boot/efi" => ("/boot/efi", "vfat", "umask=0077,shortname=winnt", 2),
            // Kept manual home keeps its own fs type.
            "/home" => ("/home", p.fs.as_str(), "defaults,noatime,nodev", 2),
            "swap" => ("none", "swap", "sw", 0),
            other => (other, p.fs.as_str(), "defaults", 2),
        };
        // Filesystem UUID: for a LUKS root the inner fs, not
        // the container (that one belongs in crypttab).
        out.push_str(&format!(
            "UUID={} {} {} {} 0 {}\n",
            p.fs_uuid_placeholder(),
            mount,
            fs,
            options,
            pass
        ));
    }
    out
}

/// GECOS field must not contain ':' ',' or newlines (passwd
/// file structure). Strip rather than fail the whole plan.
fn sanitize_gecos(name: &str) -> String {
    // Bounded, and no control characters at all (escape
    // sequences in a passwd GECOS field are terminal
    // injection wherever the file is later displayed).
    name.chars()
        .filter(|c| !matches!(c, ':' | ',') && !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

pub const FIRST_UID: u32 = 1000;

/// Shadow password-field placeholder in sealed plan text.
/// The leading `!` keeps the account locked if this text
/// were ever materialised as-is; the marker makes the
/// pending state explicit and greppable instead of dressing
/// a locked account up as a set password. The execution
/// backend replaces the whole field with a SHA-512-crypt
/// (`$6$`, `crate::shadow_crypt`) hash of the transported
/// user password before writing the installed shadow, and
/// refuses rather than writing this marker if hashing
/// fails — so the marker reaching an installed system is a
/// bug, not a fallback state.
pub const PASSWORD_PENDING_MARKER: &str = "!CRABBY-PASSWORD-PENDING";

fn user_files(state: &InstallerState) -> Vec<ConfigFile> {
    let u = &state.user;
    let groups = if u.admin {
        "sudo,audio,video,plugdev,netdev"
    } else {
        "audio,video,plugdev,netdev"
    };
    let mut files = vec![
        ConfigFile {
            path: "etc/passwd (append)".into(),
            mode: "0644",
            content: format!(
                "{}:x:{}:{}:{}:/home/{}:/bin/bash\n",
                u.username,
                FIRST_UID,
                FIRST_UID,
                sanitize_gecos(&u.full_name),
                u.username
            ),
        },
        ConfigFile {
            path: "etc/group (append)".into(),
            mode: "0644",
            content: format!(
                "{}:x:{}:\n# supplementary groups for {}: {}\n",
                u.username, FIRST_UID, u.username, groups
            ),
        },
        ConfigFile {
            path: "etc/shadow (append)".into(),
            mode: "0640",
            // Explicit password-pending marker: the password
            // is NOT set by this plan text (the hash salt is
            // drawn at execute time, so no hash can be sealed
            // here). At execute dispatch the password travels
            // on the user-password fd (never argv, plan, log);
            // the execution backend hashes it (SHA-512-crypt
            // `$6$`) and replaces this marker in the installed
            // shadow, refusing if hashing fails.
            content: format!(
                "{}:{}:20000:0:99999:7:::\n# password pending: transported on the user-password fd at execute, hashed by the execution backend; not set by this plan\n",
                u.username, PASSWORD_PENDING_MARKER
            ),
        },
        ConfigFile {
            path: "etc/hostname".into(),
            mode: "0644",
            content: format!("{}\n", u.hostname),
        },
        ConfigFile {
            path: "etc/hosts".into(),
            mode: "0644",
            content: format!(
                "127.0.0.1 localhost\n127.0.1.1 {}\n::1 localhost ip6-localhost ip6-loopback\n",
                u.hostname
            ),
        },
        ConfigFile {
            path: "etc/crabby/install-secrets.conf".into(),
            mode: "0644",
            // Seals the two-secret protocol into the manifest
            // (presence rules only, never values): the helper
            // refuses a plan/execution that disagrees.
            content: format!(
                "# Generated plan text (dry run); presence rules only, never secret values\n\
                 user_password=required-at-execute-fd\n\
                 luks_passphrase={}\n\
                 password_hashing=sha512-crypt-$6$-helper-at-execute\n\
                 shadow_marker={PASSWORD_PENDING_MARKER}\n",
                if state.encrypt_root {
                    "required-at-execute-fd"
                } else {
                    "forbidden-unencrypted-plan"
                }
            ),
        },
    ];
    if u.admin {
        files.push(ConfigFile {
            path: format!("etc/sudoers.d/{}", u.username),
            mode: "0440",
            content: format!(
                "# Generated plan text (dry run)\n{} ALL=(ALL:ALL) ALL\n",
                u.username
            ),
        });
    }
    if u.autologin {
        files.push(ConfigFile {
            path: "etc/lightdm/lightdm.conf.d/50-crabby-autologin.conf".into(),
            mode: "0644",
            content: format!(
                "[Seat:*]\nautologin-user={}\nautologin-user-timeout=0\n",
                u.username
            ),
        });
    }
    files
}

/// Build the full generated-config bundle and validate every
/// part of it. `Err(report)` when any error-severity issue is
/// present; warnings ride along in the bundle.
pub fn build_config_bundle(state: &InstallerState) -> Result<ConfigBundle, ValidationReport> {
    let parts = detailed_partitions(state);
    let mut report = validate_partition_plan(state, &parts);
    // from_state clamps out-of-range indices for display;
    // sealing a bundle must not silently substitute a
    // different language/zone/keyboard than the one chosen.
    if state.language >= LANGUAGES.len()
        || state.timezone >= TIMEZONES.len()
        || state.keyboard >= KEYBOARDS.len()
    {
        report.issues.push(Issue::err(
            "locale-index",
            "language/timezone/keyboard selection is out of range; refusing to substitute a default".into(),
        ));
    }
    let profile = LocaleProfile::from_state(state);
    report.extend(profile.validate());
    for e in state.user.errors() {
        report.issues.push(Issue::err("user", e));
    }
    let bootloader = BootloaderKind::for_state(state);

    let grub = grub_cfg(state, &parts);
    let grub_def = grub_default(state, &parts);
    match (&grub, &grub_def) {
        (Ok(text), Ok(_)) => report.extend(validate_bootloader_text_for(state, &parts, text)),
        (Err(e), _) | (_, Err(e)) => report.issues.push(Issue::err("boot-cmdline", e.clone())),
    }
    if !report.is_ok() {
        return Err(report);
    }
    let mut files = vec![
        ConfigFile {
            path: "etc/locale.conf".into(),
            mode: "0644",
            content: format!("LANG={}\n", profile.locale),
        },
        ConfigFile {
            path: "etc/vconsole.conf".into(),
            mode: "0644",
            content: format!("KEYMAP={}\nFONT=Lat2-Terminus16\n", profile.keyboard),
        },
        ConfigFile {
            path: "etc/default/keyboard".into(),
            mode: "0644",
            content: format!(
                "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{}\"\nXKBVARIANT=\"\"\nXKBOPTIONS=\"\"\n",
                profile.keyboard
            ),
        },
        ConfigFile {
            path: "etc/timezone".into(),
            mode: "0644",
            content: format!("{}\n", profile.timezone),
        },
        ConfigFile {
            path: "etc/localtime (symlink)".into(),
            mode: "0777",
            content: format!("-> /usr/share/zoneinfo/{}\n", profile.timezone),
        },
        ConfigFile {
            path: "etc/fstab".into(),
            mode: "0644",
            content: fstab(&parts, state.root_fs),
        },
    ];
    files.extend(user_files(state));
    if let Some(content) = crypttab(state, &parts) {
        files.push(ConfigFile {
            path: "etc/crypttab".into(),
            mode: "0644",
            content,
        });
    }
    if let Some(content) = cryptsetup_initramfs_conf_hook(state) {
        files.push(ConfigFile {
            path: "etc/cryptsetup-initramfs/conf-hook".into(),
            mode: "0644",
            content,
        });
    }
    files.push(ConfigFile {
        path: "etc/default/grub".into(),
        mode: "0644",
        content: grub_def.unwrap_or_default(),
    });
    files.push(ConfigFile {
        path: "boot/grub/grub.cfg".into(),
        mode: "0644",
        content: grub.unwrap_or_default(),
    });
    if bootloader == BootloaderKind::GrubUefi {
        if let Ok(sd) = systemd_boot_files(state, &parts) {
            // Alternative entry set, clearly labelled; only one
            // bootloader is ever installed by a real helper.
            for mut f in sd {
                f.content = format!(
                    "# Alternative (not installed alongside GRUB)\n{}",
                    f.content
                );
                files.push(f);
            }
        }
    }
    Ok(ConfigBundle {
        files,
        efibootmgr_argv: efibootmgr_argv(state, &parts),
        partitions: parts,
        bootloader,
        report,
    })
}

impl ConfigBundle {
    /// Human-readable dry-run manifest: every file that would
    /// be written, with its full generated content.
    pub fn render_manifest(&self) -> String {
        let mut out =
            String::from("DRY RUN config bundle: generated plan text only, nothing written.\n");
        out.push_str(&format!("Bootloader: {}\n", self.bootloader.label()));
        out.push_str("Partitions:\n");
        for p in &self.partitions {
            out.push_str(&format!(
                "  {} {} {} MiB {} role={} format={} start={}\n",
                p.device_node,
                p.mount,
                p.size_mib,
                p.fs,
                p.role,
                p.format,
                p.start_mib
                    .map(|s| format!("{s} MiB"))
                    .unwrap_or_else(|| "existing".into())
            ));
        }
        if let Some(argv) = &self.efibootmgr_argv {
            out.push_str(&format!(
                "EFI boot entry (argv, not executed): {}\n",
                argv.join(" ")
            ));
        }
        for issue in &self.report.issues {
            out.push_str(&format!(
                "{} [{}] {}\n",
                match issue.severity {
                    Severity::Error => "ERROR",
                    Severity::Warning => "warning",
                },
                issue.code,
                issue.message
            ));
        }
        for f in &self.files {
            out.push_str(&format!("\n--- {} ({}) ---\n{}", f.path, f.mode, f.content));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PartitionMode;

    fn ready() -> InstallerState {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        s
    }

    #[test]
    fn partition_node_naming() {
        assert_eq!(partition_node("/dev/nvme0n1", 2), "/dev/nvme0n1p2");
        assert_eq!(partition_node("/dev/mmcblk0", 1), "/dev/mmcblk0p1");
        assert_eq!(partition_node("/dev/sda", 3), "/dev/sda3");
        assert_eq!(partition_node("/dev/vda", 1), "/dev/vda1");
        // Digit-ending disks take the p separator (kernel rule).
        assert_eq!(partition_node("/dev/nbd0", 1), "/dev/nbd0p1");
        assert_eq!(partition_node("/dev/loop0", 2), "/dev/loop0p2");
        assert_eq!(partition_node("/dev/xvda", 1), "/dev/xvda1");
        assert_eq!(existing_partition_number("/dev/nvme0n1p2"), Some(2));
        assert_eq!(existing_partition_number("/dev/sda3"), Some(3));
        assert_eq!(existing_partition_number("/dev/sda"), None);
    }

    #[test]
    fn erase_geometry_is_aligned_and_ordered() {
        let s = ready();
        let parts = detailed_partitions(&s);
        assert_eq!(parts[0].mount, "/boot/efi");
        assert_eq!(parts[0].start_mib, Some(1));
        assert_eq!(parts[0].size_mib, 1024);
        assert_eq!(parts[1].start_mib, Some(1025));
        let report = validate_partition_plan(&s, &parts);
        assert!(report.is_ok(), "{:?}", report.issues);
        // Last partition absorbed the GPT reserves: ends 1 MiB
        // before the disk end, no warnings needed.
        let last = parts.last().unwrap();
        assert_eq!(
            last.end_mib(),
            Some(512 * MIB_PER_GIB - GPT_TAIL_RESERVE_MIB)
        );
    }

    #[test]
    fn overlap_and_duplicate_mount_are_errors() {
        let s = ready();
        let mut parts = detailed_partitions(&s);
        parts[1].start_mib = Some(512); // inside the ESP
        let report = validate_partition_plan(&s, &parts);
        assert!(report.errors().iter().any(|i| i.code == "overlap"));
        let mut parts = detailed_partitions(&s);
        parts[1].mount = "/boot/efi".into();
        let report = validate_partition_plan(&s, &parts);
        assert!(report
            .errors()
            .iter()
            .any(|i| i.code == "duplicate-mount" || i.code == "no-root"));
    }

    #[test]
    fn alongside_esp_reformat_and_small_esp_are_errors() {
        let mut s = ready();
        s.mode = PartitionMode::Alongside;
        let mut parts = detailed_partitions(&s);
        assert!(!parts[0].format, "alongside ESP is reused");
        parts[0].format = true;
        let report = validate_partition_plan(&s, &parts);
        assert!(report
            .errors()
            .iter()
            .any(|i| i.code == "esp-reformat-alongside"));
        parts[0].format = false;
        parts[0].size_mib = 128;
        let report = validate_partition_plan(&s, &parts);
        assert!(report.errors().iter().any(|i| i.code == "esp-too-small"));
    }

    #[test]
    fn locale_timezone_keyboard_validation() {
        assert!(valid_locale("en_US.UTF-8"));
        assert!(valid_locale("hi_IN.UTF-8"));
        assert!(!valid_locale("en_US"));
        assert!(!valid_locale("EN_us.UTF-8"));
        assert!(!valid_locale("en_US.UTF-8; rm -rf /"));
        assert!(valid_timezone("America/New_York"));
        assert!(valid_timezone("Asia/Kolkata"));
        assert!(!valid_timezone("../etc/passwd"));
        assert!(!valid_timezone("/etc/localtime"));
        assert!(!valid_timezone("UTC"));
        assert!(valid_keyboard_code("us"));
        assert!(!valid_keyboard_code("us;id"));
        let mut s = ready();
        s.language = 6; // Hindi hi_IN
        s.timezone = 0; // New York
        let report = LocaleProfile::from_state(&s).validate();
        assert!(report.is_ok());
        assert!(report
            .warnings()
            .iter()
            .any(|i| i.code == "locale-zone-mismatch"));
    }

    #[test]
    fn bootloader_generation_and_revalidation() {
        let s = ready();
        let parts = detailed_partitions(&s);
        let cfg = grub_cfg(&s, &parts).unwrap();
        assert!(cfg.contains("menuentry \"Crabby Linux\""));
        assert!(cfg.contains("root=UUID="));
        assert!(validate_bootloader_text(BootloaderKind::GrubUefi, &cfg).is_ok());
        let broken = cfg.replace("initrd /boot/initrd.img-", "initrd /initrd.img-");
        assert!(!validate_bootloader_text(BootloaderKind::GrubUefi, &broken).is_ok());
        let argv = efibootmgr_argv(&s, &parts).unwrap();
        assert_eq!(argv[0], "efibootmgr");
        assert!(argv.iter().any(|a| a == "Crabby Linux"));
        // BIOS: no EFI entry; bios_grub layout instead of ESP.
        let mut bios = ready();
        bios.requirements.uefi = false;
        assert_eq!(BootloaderKind::for_state(&bios), BootloaderKind::GrubBios);
        assert!(efibootmgr_argv(&bios, &parts).is_none());
        let bios_parts = detailed_partitions(&bios);
        assert_eq!(bios_parts[0].mount, "bios_grub");
        assert_eq!(bios_parts[0].role, "bios_grub");
        assert_eq!(bios_parts[0].fs, "none");
        assert!(!bios_parts.iter().any(|p| p.mount == "/boot/efi"));
        assert!(validate_partition_plan(&bios, &bios_parts).is_ok());
        let bios_cfg = grub_cfg(&bios, &bios_parts).unwrap();
        assert!(validate_bootloader_text_for(&bios, &bios_parts, &bios_cfg).is_ok());
        // LUKS: Debian cryptopts, one root=, distinct UUID layers.
        let mut luks = ready();
        luks.encrypt_root = true;
        let luks_parts = detailed_partitions(&luks);
        let cmdline = kernel_cmdline(&luks, &luks_parts).unwrap();
        assert!(
            cmdline.contains("cryptopts=target=crabby-root,source=UUID="),
            "{cmdline}"
        );
        assert!(!cmdline.contains("cryptdevice="));
        assert_eq!(cmdline.matches("root=").count(), 1, "{cmdline}");
        assert!(!cmdline.contains("correct-horse"));
        let root = luks_parts.iter().find(|p| p.mount == "/").unwrap();
        let esp = luks_parts.iter().find(|p| p.mount == "/boot/efi").unwrap();
        let inner = root.inner_uuid_placeholder.as_deref().unwrap();
        assert_ne!(inner, root.uuid_placeholder);
        assert_ne!(inner, esp.uuid_placeholder);
        assert_ne!(root.uuid_placeholder, esp.uuid_placeholder);
        assert!(cmdline.contains(&format!("root=UUID={inner}")));
        assert!(cmdline.contains(&format!("source=UUID={}", root.uuid_placeholder)));
    }

    #[test]
    fn bundle_contains_all_config_and_no_password() {
        let s = ready();
        let bundle = build_config_bundle(&s).unwrap();
        let paths: Vec<&str> = bundle.files.iter().map(|f| f.path.as_str()).collect();
        for expected in [
            "etc/locale.conf",
            "etc/vconsole.conf",
            "etc/timezone",
            "etc/fstab",
            "etc/hostname",
            "boot/grub/grub.cfg",
            "etc/default/grub",
        ] {
            assert!(paths.contains(&expected), "missing {expected}: {paths:?}");
        }
        let manifest = bundle.render_manifest();
        assert!(manifest.contains("DRY RUN"));
        assert!(!manifest.contains("correct-horse"), "password leaked");
        assert!(manifest.contains("LANG=en_US.UTF-8"));
        assert!(manifest.contains("America/New_York"));
        // Shadow plan text is the explicit password-pending
        // placeholder (the `$6$` hash is computed by the
        // backend at execute, never sealed here), sudoers
        // present for admin.
        assert!(manifest.contains(PASSWORD_PENDING_MARKER));
        assert!(manifest.contains("password_hashing=sha512-crypt-$6$-helper-at-execute"));
        assert!(!manifest.contains("password set by helper"));
        assert!(paths.contains(&"etc/crabby/install-secrets.conf"));
        assert!(
            !paths.contains(&"etc/crypttab"),
            "plain plan has no crypttab"
        );
        assert!(paths.iter().any(|p| p.starts_with("etc/sudoers.d/")));
        // Non-admin + autologin variants.
        let mut s2 = ready();
        s2.user.admin = false;
        s2.user.autologin = true;
        let b2 = build_config_bundle(&s2).unwrap();
        assert!(!b2
            .files
            .iter()
            .any(|f| f.path.starts_with("etc/sudoers.d/")));
        assert!(b2.files.iter().any(|f| f.path.contains("autologin")));
    }

    #[test]
    fn bundle_refuses_boot_medium_and_bad_user() {
        let mut s = ready();
        s.disk = 2; // live USB
        assert!(build_config_bundle(&s).is_err());
        let mut s = ready();
        s.user.username = "root".into();
        let report = build_config_bundle(&s).unwrap_err();
        assert!(report.errors().iter().any(|i| i.code == "user"));
    }

    #[test]
    fn uuid_and_gecos_safety() {
        assert!(valid_uuid("00000000-0000-4000-8000-000000000001"));
        assert!(!valid_uuid("not-a-uuid"));
        assert!(!valid_uuid("00000000-0000-4000-8000-00000000001g"));
        assert_eq!(sanitize_gecos("Doe, Jane: x\nroot"), "Doe Jane xroot");
    }
    #[test]
    fn luks_bundle_has_crypttab_conf_hook_and_unlock_parity() {
        let mut s = ready();
        s.encrypt_root = true;
        let bundle = build_config_bundle(&s).unwrap();
        let get = |path: &str| {
            bundle
                .files
                .iter()
                .find(|f| f.path == path)
                .map(|f| f.content.as_str())
        };
        let root = bundle.partitions.iter().find(|p| p.mount == "/").unwrap();
        let inner = root.inner_uuid_placeholder.as_deref().unwrap();
        let crypttab = get("etc/crypttab").expect("crypttab in LUKS bundle");
        assert!(crypttab.contains(&format!(
            "crabby-root UUID={} none luks",
            root.uuid_placeholder
        )));
        let hook = get("etc/cryptsetup-initramfs/conf-hook").expect("conf-hook in LUKS bundle");
        assert!(hook.contains("CRYPTSETUP=y"));
        let fstab = get("etc/fstab").unwrap();
        assert!(fstab.contains(&format!("UUID={inner} / ")), "{fstab}");
        assert!(!fstab.contains(&format!("UUID={} / ", root.uuid_placeholder)));
        assert!(fstab.contains(" none swap sw 0 0"), "{fstab}");
        let grub = get("boot/grub/grub.cfg").unwrap();
        assert!(grub.contains("insmod luks2"));
        assert!(grub.contains("insmod cryptodisk"));
        assert!(grub.contains(&format!(
            "cryptomount -u {}",
            root.uuid_placeholder.replace('-', "")
        )));
        assert!(grub.contains(&format!("search --no-floppy --fs-uuid --set=root {inner}")));
        // Recovery parity: both linux lines unlock identically.
        let linux: Vec<&str> = grub
            .lines()
            .filter(|l| l.trim_start().starts_with("linux "))
            .collect();
        assert_eq!(linux.len(), 2);
        for line in &linux {
            assert!(line.contains("cryptopts=target=crabby-root"), "{line}");
            assert_eq!(line.matches("root=").count(), 1, "{line}");
            assert!(line.contains(KERNEL_PATH_PLACEHOLDER), "{line}");
        }
        assert!(linux[1].contains(" single"));
        assert!(get("etc/default/grub")
            .unwrap()
            .contains("GRUB_ENABLE_CRYPTODISK=y"));
        assert!(validate_bootloader_text_for(&s, &bundle.partitions, grub).is_ok());
        // Removing cryptomount breaks validation.
        let broken = grub.replace("cryptomount", "echo");
        assert!(!validate_bootloader_text_for(&s, &bundle.partitions, &broken).is_ok());
    }

    #[test]
    fn btrfs_root_gets_btrfs_module_not_ext2() {
        let mut s = ready();
        s.root_fs = crate::model::RootFs::Btrfs;
        let parts = detailed_partitions(&s);
        let cfg = grub_cfg(&s, &parts).unwrap();
        assert!(cfg.contains("insmod btrfs"));
        assert!(!cfg.contains("insmod ext2"));
        assert!(validate_bootloader_text_for(&s, &parts, &cfg).is_ok());
        let wrong = cfg.replace("insmod btrfs", "insmod ext2");
        let report = validate_bootloader_text_for(&s, &parts, &wrong);
        assert!(report.errors().iter().any(|i| i.code == "boot-fs-module"));
    }

    #[test]
    fn bios_bundle_is_bootable_shape_and_uefi_mismatch_refuses() {
        let mut s = ready();
        s.requirements.uefi = false;
        let bundle = build_config_bundle(&s).unwrap();
        assert_eq!(bundle.bootloader, BootloaderKind::GrubBios);
        assert!(bundle.partitions.iter().any(|p| p.role == "bios_grub"));
        let fstab = bundle.files.iter().find(|f| f.path == "etc/fstab").unwrap();
        assert!(!fstab.content.contains("bios_grub"));
        assert!(!fstab.content.contains("/boot/efi"));
        // Same parts judged as UEFI: firmware mismatch.
        let mut uefi = ready();
        uefi.requirements.uefi = true;
        let report = validate_partition_plan(&uefi, &bundle.partitions);
        assert!(report.errors().iter().any(|i| i.code == "no-esp"));
        assert!(report
            .errors()
            .iter()
            .any(|i| i.code == "bios-grub-on-uefi"));
    }

    #[test]
    fn hostile_geometry_saturates_instead_of_wrapping() {
        let mut part = detailed_partitions(&ready()).remove(0);
        part.start_mib = Some(u64::MAX - 1);
        part.size_mib = u64::MAX;
        assert_eq!(part.end_mib(), Some(u64::MAX));
        let report = validate_partition_plan(&ready(), &[part]);
        assert!(report.errors().iter().any(|i| i.code == "beyond-disk"));
        // Existing partition numbered u32::MAX in alongside
        // mode: next created number saturates, never wraps
        // to a colliding 0.
        let mut s = ready();
        s.mode = crate::model::PartitionMode::Alongside;
        s.disks[0].partitions[0].name = "/dev/nvme0n1p4294967295".into();
        let parts = detailed_partitions(&s);
        assert!(parts.iter().all(|p| p.number >= 1), "{parts:?}");
        // ...and the resulting plan is refused, not sealed:
        // number out of GPT range, malformed placeholder.
        let report = validate_partition_plan(&s, &parts);
        assert!(!report.is_ok(), "{:?}", report.issues);
    }

    #[test]
    fn hostile_partition_fields_are_refused_not_interpolated() {
        let s = ready();
        // Injection through an extra mount / fs / device node.
        let mut parts = detailed_partitions(&s);
        parts[1].mount = "/var\nUUID=evil / ext4 defaults 0 1".into();
        assert!(!validate_partition_plan(&s, &parts).is_ok());
        let mut parts = detailed_partitions(&s);
        parts[1].fs = "ext4\nUUID=evil".into();
        assert!(!validate_partition_plan(&s, &parts).is_ok());
        let mut parts = detailed_partitions(&s);
        parts[1].device_node = "/dev/sdz9".into(); // not this disk
        let report = validate_partition_plan(&s, &parts);
        assert!(report
            .errors()
            .iter()
            .any(|i| i.code == "partition-device-unbound"));
        // Duplicate UUID placeholder across layers.
        let mut parts = detailed_partitions(&s);
        parts[1].uuid_placeholder = parts[0].uuid_placeholder.clone();
        let report = validate_partition_plan(&s, &parts);
        assert!(report.errors().iter().any(|i| i.code == "duplicate-uuid"));
        // Unformatted root / reformatted shared ESP shapes.
        let mut parts = detailed_partitions(&s);
        parts[1].format = false;
        assert!(!validate_partition_plan(&s, &parts).is_ok());
        // Erase partition claiming to be existing.
        let mut parts = detailed_partitions(&s);
        parts[1].start_mib = None;
        assert!(!validate_partition_plan(&s, &parts).is_ok());
        // Oversized plan refuses before pairwise scans.
        let many = vec![detailed_partitions(&s).remove(0); 129];
        let report = validate_partition_plan(&s, &many);
        assert!(report
            .errors()
            .iter()
            .any(|i| i.code == "too-many-partitions"));
    }

    #[test]
    fn duplicate_root_and_bad_swap_uuid_refuse_cmdline_and_crypttab() {
        let mut s = ready();
        s.encrypt_root = true;
        let mut parts = detailed_partitions(&s);
        let root = parts.iter().find(|p| p.mount == "/").unwrap().clone();
        parts.push(root);
        assert!(kernel_cmdline(&s, &parts).is_err());
        assert!(crypttab(&s, &parts).is_none());
        // Forged crypttab entry through the container UUID.
        let mut parts = detailed_partitions(&s);
        for p in &mut parts {
            if p.mount == "/" {
                p.uuid_placeholder = "x\nvictim UUID=evil none luks".into();
            }
        }
        assert!(crypttab(&s, &parts).is_none());
        assert!(kernel_cmdline(&s, &parts).is_err());
        // Malformed swap UUID: refuse, never drop resume=.
        let s = ready();
        let mut parts = detailed_partitions(&s);
        for p in &mut parts {
            if p.mount == "swap" {
                p.uuid_placeholder = "not-a-uuid".into();
            }
        }
        assert!(kernel_cmdline(&s, &parts).is_err());
        // Out-of-range locale index must not clamp-seal.
        let mut s = ready();
        s.language = usize::MAX;
        assert!(build_config_bundle(&s).is_err());
    }

    #[test]
    fn bootloader_text_rejects_extra_directives() {
        let s = ready();
        let parts = detailed_partitions(&s);
        let cfg = grub_cfg(&s, &parts).unwrap();
        assert!(validate_bootloader_text(BootloaderKind::GrubUefi, &cfg).is_ok());
        for evil in [
            format!("{cfg}menuentry \"Evil\" {{\n chainloader /evil.efi\n}}\n"),
            format!("{cfg}set superusers=\"root\"\n"),
            format!("{cfg}password hunter2\n"),
        ] {
            assert!(
                !validate_bootloader_text(BootloaderKind::GrubUefi, &evil).is_ok(),
                "{evil}"
            );
        }
        // Comment-only and prefix-spoofed presence claims are
        // not boot configuration: `text.contains` let a comment
        // stand in for insmod/title/kernel/root, and
        // `insmod part_gpt_evil` contains `insmod part_gpt`.
        for evil in [
            cfg.replace("insmod part_gpt", "# insmod part_gpt"),
            cfg.replace("insmod part_gpt", "insmod part_gpt_evil"),
            cfg.replace("insmod ext2", "# insmod ext2"),
        ] {
            assert!(
                !validate_bootloader_text_for(&s, &parts, &evil).is_ok(),
                "{evil}"
            );
        }
        // systemd-boot: a comment-only entry is unbootable,
        // however many required substrings the comments carry.
        let comment_only = "# title Crabby Linux\n# linux /vmlinuz-6.1\n\
                            # options root=UUID=00000000-0000-4000-8000-000000000001\n";
        assert!(!validate_bootloader_text(BootloaderKind::SystemdBoot, comment_only).is_ok());
        let spoofed = "title Crabby LinuxEvil\nlinux /vmlinuz-\n\
                       initrd /initrd.img-\noptions root=UUID=\n";
        assert!(!validate_bootloader_text(BootloaderKind::SystemdBoot, spoofed).is_ok());
        // Oversized text refuses as one bounded issue, not an
        // unbounded Vec of per-line errors copying hostile lines.
        let huge = "evil line\n".repeat(20_000);
        let report = validate_bootloader_text(BootloaderKind::GrubUefi, &huge);
        assert!(!report.is_ok());
        assert!(report.issues.len() <= 4, "{}", report.issues.len());
    }

    #[test]
    fn proof45_bootloader_vocabulary_structure_and_parity() {
        let s = ready();
        let parts = detailed_partitions(&s);
        let cfg = grub_cfg(&s, &parts).unwrap();
        assert!(
            validate_bootloader_text(BootloaderKind::GrubUefi, &cfg).is_ok(),
            "{cfg}"
        );
        let root_uuid = parts
            .iter()
            .find(|p| p.mount == "/")
            .unwrap()
            .fs_uuid_placeholder()
            .to_string();
        let other_uuid = "00000000-0000-4000-8000-000000000099";
        let mut evils = vec![
            cfg.replacen(" ro quiet", " ro quiet init=/bin/sh", 1),
            cfg.replacen(" ro quiet", " ro quiet systemd.unit=rescue.target", 1),
            cfg.replace("insmod part_gpt\n", "insmod part_gpt\ninsmod evil_module\n"),
            cfg.replace("set timeout=5\n", "set timeout=5\nset timeout=0\n"),
            cfg.replace("set default=0", "set default=1"),
            cfg.replacen(" root=UUID=", "\u{a0}root=UUID=", 1),
            cfg.replacen(
                "initrd /boot/initrd.img-CRABBY-KERNEL-VERSION",
                "initrd /boot/initrd.img-9.9.9",
                1,
            ),
            cfg.replacen(
                "linux /boot/vmlinuz-CRABBY-KERNEL-VERSION",
                "linux /boot/vmlinuz-../../evil",
                1,
            ),
            cfg.replacen(
                &format!("search --no-floppy --fs-uuid --set=root {root_uuid}"),
                &format!("search --no-floppy --fs-uuid --set=root {other_uuid}"),
                1,
            ),
            cfg.replace(" single\n", "\n"),
            cfg.replacen("splash resume", "splash single resume", 1),
        ];
        // Second entry root differs from the first.
        let pos = cfg.rfind(&root_uuid).unwrap();
        let mut diff_root = cfg.clone();
        diff_root.replace_range(pos..pos + root_uuid.len(), other_uuid);
        evils.push(diff_root);
        // Nested menuentry: brace counts still balance.
        evils.push(format!(
            "{} }}\n",
            cfg.replacen(
                "}\nmenuentry \"Crabby Linux (recovery)\"",
                "menuentry \"Crabby Linux (recovery)\"",
                1
            )
        ));
        for evil in &evils {
            assert!(
                !validate_bootloader_text(BootloaderKind::GrubUefi, evil).is_ok(),
                "{evil}"
            );
        }
        // systemd-boot vocabulary.
        let entry = format!("title Crabby Linux\nlinux /vmlinuz-6.1\ninitrd /initrd.img-6.1\noptions root=UUID={root_uuid} ro quiet splash crabby.locale=en_US.UTF-8 crabby.keyboard=us\n");
        assert!(
            validate_bootloader_text(BootloaderKind::SystemdBoot, &entry).is_ok(),
            "{:?}",
            validate_bootloader_text(BootloaderKind::SystemdBoot, &entry).issues
        );
        for evil in [
            format!("editor yes\n{entry}"),
            format!("default evil.conf\n{entry}"),
            entry.replace("splash", "splash init=/bin/sh"),
            entry.replace("initrd.img-6.1", "initrd.img-6.2"),
        ] {
            assert!(
                !validate_bootloader_text(BootloaderKind::SystemdBoot, &evil).is_ok(),
                "{evil}"
            );
        }
    }
}
