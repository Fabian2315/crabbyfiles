//! Calamares-style installer model: steps, choices, validation,
//! partition layout computation and the dry-run job plan.
//!
//! Calamares is the reference flow (welcome/language, location,
//! keyboard, partitions, users, summary, install, finished) and
//! the reference job vocabulary (partition, mount, unpackfs,
//! machineid, fstab, locale, keyboard, users, displaymanager,
//! grub, umount). This is our own pure-Rust implementation of
//! that shape on the Crabby UI engine, not Calamares itself:
//! no Qt, no C, no new dependencies.
//!
//! Safety contract: this crate is a prototype. It computes and
//! displays a plan and simulates progress; it never opens,
//! partitions, formats or writes a disk. [`InstallPlan::
//! execute_real`] always refuses. Real execution needs the
//! privileged helper, QEMU install test and real-hardware gates
//! in `docs/DISTRO_INSTALLER.md`.

use crate::persistence::{Encryption, PersistencePlan, TargetFacts};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Welcome,
    Location,
    Keyboard,
    Partitions,
    Users,
    Summary,
    Install,
    Finished,
}

impl Step {
    pub const ALL: [Step; 8] = [
        Step::Welcome,
        Step::Location,
        Step::Keyboard,
        Step::Partitions,
        Step::Users,
        Step::Summary,
        Step::Install,
        Step::Finished,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Step::Welcome => "Welcome",
            Step::Location => "Location",
            Step::Keyboard => "Keyboard",
            Step::Partitions => "Partitions",
            Step::Users => "Users",
            Step::Summary => "Summary",
            Step::Install => "Install",
            Step::Finished => "Finished",
        }
    }
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|s| s.title().eq_ignore_ascii_case(name))
            .copied()
    }
}

pub const LANGUAGES: [(&str, &str); 8] = [
    ("English (United States)", "en_US.UTF-8"),
    ("English (United Kingdom)", "en_GB.UTF-8"),
    ("Español", "es_ES.UTF-8"),
    ("Deutsch", "de_DE.UTF-8"),
    ("Français", "fr_FR.UTF-8"),
    ("Português (Brasil)", "pt_BR.UTF-8"),
    ("Hindi", "hi_IN.UTF-8"),
    ("Japanese", "ja_JP.UTF-8"),
];

/// (city label, IANA zone). Fixed list for the prototype; a real
/// build reads the system tzdata list.
pub const TIMEZONES: [(&str, &str); 8] = [
    ("New York", "America/New_York"),
    ("Chicago", "America/Chicago"),
    ("Denver", "America/Denver"),
    ("Los Angeles", "America/Los_Angeles"),
    ("London", "Europe/London"),
    ("Berlin", "Europe/Berlin"),
    ("Kolkata", "Asia/Kolkata"),
    ("Tokyo", "Asia/Tokyo"),
];

pub const KEYBOARDS: [(&str, &str); 7] = [
    ("English (US)", "us"),
    ("English (UK)", "gb"),
    ("Spanish", "es"),
    ("German", "de"),
    ("French", "fr"),
    ("Portuguese (Brazil)", "br"),
    ("Japanese", "jp"),
];

#[derive(Debug, Clone, PartialEq)]
pub struct ExistingPartition {
    pub name: String,
    /// Whole-GiB floor of `size_mib`, kept for legacy display
    /// surfaces. Never use it for geometry: a 512 MiB ESP
    /// floors to 0 GiB here and is still a valid ESP.
    pub size_gib: u32,
    /// Exact probed size in MiB (512-byte sectors / 2048).
    /// Zero means a legacy/demo constructor only supplied
    /// `size_gib`; `effective_size_mib` then falls back.
    pub size_mib: u64,
    /// Filesystem type, or "unknown" when probing could not
    /// determine it read-only. Never invented.
    pub fs: String,
    pub label: String,
    /// Filesystem UUID from /dev/disk/by-uuid when probed;
    /// empty when unknown.
    pub uuid: String,
}

impl ExistingPartition {
    pub fn new(name: &str, size_mib: u64, fs: &str, label: &str, uuid: &str) -> Self {
        Self {
            name: name.into(),
            size_gib: u32::try_from(size_mib / 1024).unwrap_or(u32::MAX),
            size_mib,
            fs: fs.into(),
            label: label.into(),
            uuid: uuid.into(),
        }
    }
    /// MiB-precision size for layout/geometry decisions.
    pub fn effective_size_mib(&self) -> u64 {
        if self.size_mib > 0 {
            self.size_mib
        } else {
            u64::from(self.size_gib) * 1024
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Disk {
    pub device: String,
    pub model: String,
    /// Hardware serial / WWN from sysfs (`device/serial`, else
    /// `device/wwid`), normalised by the probe. `None` when the
    /// device exposes neither (demo data, some virtual disks):
    /// identity then rests on path+model+size+removable only,
    /// and the helper refuses a sealed plan that omits a serial
    /// its own probe can see. Never invented.
    pub serial: Option<String>,
    pub size_gib: u32,
    pub removable: bool,
    /// The live system booted from this device: installing onto
    /// it (or persisting onto its ISO partition) is refused.
    pub is_boot_medium: bool,
    /// Probe safety verdict: `Some(reason)` refuses this disk
    /// as an install target (boot medium, running root,
    /// mounted partitions, virtual device, unknown size).
    /// `None` = offerable (execution gates still apply).
    pub refusal: Option<String>,
    pub partitions: Vec<ExistingPartition>,
}

/// Demo disks for the prototype/screenshots. Labelled as demo
/// data in the UI; a real build probes lsblk/udev.
pub fn demo_disks() -> Vec<Disk> {
    vec![
        Disk {
            device: "/dev/nvme0n1".into(),
            model: "Demo NVMe SSD".into(),
            serial: None,
            size_gib: 512,
            removable: false,
            is_boot_medium: false,
            refusal: None,
            partitions: vec![
                ExistingPartition {
                    name: "/dev/nvme0n1p1".into(),
                    size_gib: 1,
                    size_mib: 1024,
                    fs: "fat32".into(),
                    label: "EFI".into(),
                    uuid: String::new(),
                },
                ExistingPartition {
                    name: "/dev/nvme0n1p2".into(),
                    size_gib: 400,
                    size_mib: 400 * 1024,
                    fs: "ntfs".into(),
                    label: "Windows".into(),
                    uuid: String::new(),
                },
                ExistingPartition {
                    name: "/dev/nvme0n1p3".into(),
                    size_gib: 111,
                    size_mib: 111 * 1024,
                    fs: "ext4".into(),
                    label: "data".into(),
                    uuid: String::new(),
                },
            ],
        },
        Disk {
            device: "/dev/sda".into(),
            model: "Demo SATA SSD".into(),
            serial: None,
            size_gib: 256,
            removable: false,
            is_boot_medium: false,
            refusal: None,
            partitions: vec![ExistingPartition {
                name: "/dev/sda1".into(),
                size_gib: 256,
                size_mib: 256 * 1024,
                fs: "ext4".into(),
                label: "old-linux".into(),
                uuid: String::new(),
            }],
        },
        Disk {
            device: "/dev/sdb".into(),
            model: "Demo USB stick (live medium)".into(),
            serial: None,
            size_gib: 32,
            removable: true,
            is_boot_medium: true,
            refusal: Some(
                "live boot medium: installing onto the device we booted from is refused".into(),
            ),
            partitions: vec![ExistingPartition {
                name: "/dev/sdb1".into(),
                size_gib: 4,
                size_mib: 4 * 1024,
                fs: "iso9660".into(),
                label: "CRABBY_LIVE".into(),
                uuid: String::new(),
            }],
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionMode {
    EraseDisk,
    Alongside,
    Manual,
}

impl PartitionMode {
    pub const ALL: [PartitionMode; 3] = [
        PartitionMode::EraseDisk,
        PartitionMode::Alongside,
        PartitionMode::Manual,
    ];
    pub fn title(self) -> &'static str {
        match self {
            PartitionMode::EraseDisk => "Erase disk",
            PartitionMode::Alongside => "Install alongside",
            PartitionMode::Manual => "Manual partitioning",
        }
    }
    pub fn blurb(self) -> &'static str {
        match self {
            PartitionMode::EraseDisk => {
                "Use the whole disk for Crabby Linux. Everything on it is removed."
            }
            PartitionMode::Alongside => {
                "Shrink an existing partition and install in the freed space."
            }
            PartitionMode::Manual => {
                "Choose existing partitions for root, EFI, swap and home yourself."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootFs {
    Ext4,
    Btrfs,
}

impl RootFs {
    pub fn label(self) -> &'static str {
        match self {
            RootFs::Ext4 => "ext4",
            RootFs::Btrfs => "btrfs",
        }
    }
}

/// One partition in the computed layout.
#[derive(Debug, Clone, PartialEq)]
pub struct PlannedPartition {
    pub mount: String,
    /// Whole-GiB floor of `size_mib` for legacy display.
    pub size_gib: u32,
    /// Exact planned size in MiB; geometry uses this.
    pub size_mib: u64,
    pub fs: String,
    pub format: bool,
    pub note: String,
    /// Existing device node in manual mode (the partition the
    /// user actually chose); `None` for partitions the plan
    /// creates, whose node follows from disk + number.
    pub device: Option<String>,
}

impl PlannedPartition {
    pub fn new(mount: &str, size_mib: u64, fs: &str, format: bool, note: String) -> Self {
        Self {
            mount: mount.into(),
            size_gib: u32::try_from(size_mib / 1024).unwrap_or(u32::MAX),
            size_mib,
            fs: fs.into(),
            format,
            note,
            device: None,
        }
    }
    pub fn effective_size_mib(&self) -> u64 {
        if self.size_mib > 0 {
            self.size_mib
        } else {
            u64::from(self.size_gib) * 1024
        }
    }
}

pub const ESP_GIB: u32 = 1;
pub const ESP_MIB: u64 = 1024;
/// GPT BIOS boot partition (EF02): GRUB core.img lives here
/// on BIOS+GPT; 2 MiB leaves headroom over the 1 MiB minimum.
pub const BIOS_GRUB_MIB: u64 = 2;
pub const SWAP_GIB: u32 = 4;
pub const SWAP_MIB: u64 = 4096;
pub const MIN_INSTALL_GIB: u32 = 16;

#[derive(Clone, PartialEq)]
pub struct UserAccount {
    pub full_name: String,
    pub username: String,
    pub hostname: String,
    pub password: String,
    pub password_confirm: String,
    pub autologin: bool,
    pub admin: bool,
}

/// Manual Debug: password fields are always redacted (no
/// value, no length), so a stray `{:?}` of the account or of
/// the whole installer state can never leak the password.
impl std::fmt::Debug for UserAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserAccount")
            .field("full_name", &self.full_name)
            .field("username", &self.username)
            .field("hostname", &self.hostname)
            .field("password", &"<redacted>")
            .field("password_confirm", &"<redacted>")
            .field("autologin", &self.autologin)
            .field("admin", &self.admin)
            .finish()
    }
}

impl Default for UserAccount {
    fn default() -> Self {
        Self {
            full_name: String::new(),
            username: String::new(),
            hostname: "crabby-pc".into(),
            password: String::new(),
            password_confirm: String::new(),
            autologin: false,
            admin: true,
        }
    }
}

/// Derive a login name from a display name ("Roshan Singh" ->
/// "roshan"). ASCII-lowercase letters/digits, must not start
/// with a digit.
pub fn derive_username(full_name: &str) -> String {
    let first = full_name.split_whitespace().next().unwrap_or("");
    let mut out: String = first
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    while out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.remove(0);
    }
    out.truncate(32);
    // Never auto-fill a reserved system account: empty means
    // the user must choose, validation blocks meanwhile.
    if is_reserved_username(&out) {
        return String::new();
    }
    out
}

/// Invisible/format characters that can forge displayed or
/// sealed text (bidi controls, zero-width, line/paragraph
/// separators, BOM, soft hyphen, braille blank, filler).
pub(crate) fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{2800}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
        | '\u{17b4}' | '\u{17b5}')
}

/// Reserved system account names, shared verbatim by the
/// wizard and the privileged helper (`helper::valid_username`
/// delegates here) so the two can never drift: Debian system
/// users/groups, privilege-bearing names (`sudo`, `admin`),
/// the live-session user (`crabby`), and — via
/// [`is_reserved_username`] — the `systemd-*` dynamic-user
/// namespace.
pub const RESERVED_USERNAMES: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "sshd",
    "polkitd",
    "messagebus",
    "crabby",
    "sudo",
    "admin",
    "adm",
    "cdrom",
    "dip",
    "plugdev",
    "netdev",
    "audio",
    "video",
    "staff",
    "users",
    "nogroup",
    "shadow",
    "operator",
    "ftp",
    "dbus",
    "avahi",
    "colord",
    "geoclue",
    "gdm",
    "lightdm",
    "pulse",
    "rtkit",
    "saned",
    "usbmux",
    "whoopsie",
    "dnsmasq",
    "dhcpcd",
    "ntp",
    "postgres",
    "mysql",
    "redis",
    "mongodb",
    "_apt",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "systemd-coredump",
];

pub fn is_reserved_username(u: &str) -> bool {
    RESERVED_USERNAMES.contains(&u) || u.starts_with("systemd-")
}

pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && !is_reserved_username(u)
}

pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && !h.starts_with('-')
        && !h.ends_with('-')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// 0 (empty) .. 4 (strong). Length + character classes; common
/// passwords score low regardless.
pub fn password_strength(pw: &str) -> u8 {
    if pw.is_empty() {
        return 0;
    }
    // Common-derived, not just common-exact: "Password1!" and
    // "password1234" are the first guesses in any dictionary
    // run, however many character classes they tick. A repeated
    // unit ("aaaaaaaaaaaa", "abcabcabcabc") likewise earns no
    // length credit. Both cap at 1, below the autologin gate.
    let lower = pw.to_ascii_lowercase();
    const COMMON: [&str; 8] = [
        "password", "123456", "qwerty", "letmein", "crabby", "changeme", "iloveyou", "welcome",
    ];
    // Leet/separator laundering ("P@ssw0rd!", "pass-word-1")
    // is still the common password.
    let leet: String = lower
        .chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '0' => 'o',
            '1' | '!' => 'i',
            '3' => 'e',
            '5' | '$' => 's',
            '7' => 't',
            c => c,
        })
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if COMMON.iter().any(|c| lower.contains(c) || leet.contains(c)) {
        return 1;
    }
    // Alphabet/digit/keyboard sequences earn no length credit.
    let seq_chars: Vec<char> = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if seq_chars.len() >= 8 {
        const ROWS: [&str; 4] = [
            "abcdefghijklmnopqrstuvwxyz",
            "0123456789",
            "qwertyuiop",
            "asdfghjkl",
        ];
        let sequential = ROWS.iter().any(|row| {
            let pos: Vec<Option<usize>> = seq_chars.iter().map(|c| row.find(*c)).collect();
            pos.iter().all(|p| p.is_some())
                && pos.windows(2).all(|w| {
                    let (a, b) = (w[0].unwrap(), w[1].unwrap());
                    b == a + 1 || a == b + 1
                })
        });
        if sequential {
            return 1;
        }
    }
    let chars: Vec<char> = pw.chars().collect();
    let repeated = (1..=4).any(|unit| {
        chars.len() > unit && chars.iter().enumerate().all(|(i, c)| *c == chars[i % unit])
    });
    if repeated {
        return 1;
    }
    let classes = [
        pw.chars().any(|c| c.is_ascii_lowercase()),
        pw.chars().any(|c| c.is_ascii_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    // Length is characters, not bytes: multibyte padding is
    // not entropy.
    let nchars = pw.chars().count();
    let mut score = 0u8;
    if nchars >= 8 {
        score += 1;
    }
    if nchars >= 12 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }
    if classes == 4 && nchars >= 10 {
        score += 1;
    }
    score.min(4)
}

impl UserAccount {
    pub fn errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        let name = self.full_name.trim();
        if name.is_empty() {
            e.push("enter your name".into());
        } else if name.chars().count() > 64
            || name.starts_with('-')
            || name
                .chars()
                .any(|c| c.is_control() || is_format_char(c) || matches!(c, ':' | ',' | '&'))
        {
            // The name lands in the passwd GECOS field: ':'/','
            // forge account fields, '&' expands to the username,
            // control/format chars forge the displayed identity.
            e.push("name must be plain text without : , & or control characters".into());
        }
        if !valid_username(&self.username) {
            e.push(
                "username must start with a lowercase letter, use a-z 0-9 _ -, and not be a reserved system name (root, sudo, admin, systemd-*, crabby, ...)"
                    .into(),
            );
        }
        if !valid_hostname(&self.hostname) {
            e.push(
                "computer name must be letters/digits/hyphens, not starting or ending with -"
                    .into(),
            );
        }
        if self.password.chars().count() < 8 {
            e.push("password must be at least 8 characters".into());
        }
        if self
            .password
            .chars()
            .any(|c| c.is_control() || is_format_char(c))
        {
            e.push("password must not contain control or invisible characters".into());
        }
        if self.password != self.password_confirm {
            e.push("passwords do not match".into());
        }
        if self.autologin && password_strength(&self.password) < 2 {
            e.push(
                "autologin with a weak password is refused; strengthen it or turn autologin off"
                    .into(),
            );
        }
        e
    }
}

/// Welcome-step requirement checks (Calamares shows these on
/// Welcome). Demo values in the prototype, labelled as such.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Requirements {
    pub ram_gib: u32,
    pub free_disk_gib: u32,
    pub uefi: bool,
    pub network: bool,
    pub on_ac_power: bool,
}

impl Default for Requirements {
    fn default() -> Self {
        Self {
            ram_gib: 16,
            free_disk_gib: 512,
            uefi: true,
            network: true,
            on_ac_power: true,
        }
    }
}

impl Requirements {
    /// (label, ok, detail). RAM/disk are hard gates; network and
    /// AC power are warnings (install works offline/on battery).
    pub fn checks(&self) -> Vec<(String, bool, String)> {
        vec![
            (
                "Memory".into(),
                self.ram_gib >= 4,
                format!("{} GiB (4 GiB minimum)", self.ram_gib),
            ),
            (
                "Disk space".into(),
                self.free_disk_gib >= MIN_INSTALL_GIB,
                format!(
                    "{} GiB available ({} GiB minimum)",
                    self.free_disk_gib, MIN_INSTALL_GIB
                ),
            ),
            (
                "Firmware".into(),
                true,
                if self.uefi {
                    "UEFI (EFI system partition will be created)".into()
                } else {
                    "BIOS (GRUB core in a GPT bios_grub/EF02 partition, boot code in the protective MBR)".into()
                },
            ),
            (
                "Network".into(),
                self.network,
                if self.network {
                    "connected (updates can download during install)".into()
                } else {
                    "offline: install still works, updates wait".into()
                },
            ),
            (
                "Power".into(),
                self.on_ac_power,
                if self.on_ac_power {
                    "plugged in".into()
                } else {
                    "on battery: plug in before installing".into()
                },
            ),
        ]
    }
    pub fn hard_gates_ok(&self) -> bool {
        self.ram_gib >= 4 && self.free_disk_gib >= MIN_INSTALL_GIB
    }
}

#[derive(Clone, PartialEq)]
pub struct InstallerState {
    pub step: Step,
    pub language: usize,
    pub timezone: usize,
    pub keyboard: usize,
    pub keyboard_test: String,
    pub disks: Vec<Disk>,
    pub disk: usize,
    pub mode: PartitionMode,
    pub root_fs: RootFs,
    pub encrypt_root: bool,
    pub separate_home: bool,
    pub swap: bool,
    /// Alongside: GiB to give Crabby Linux.
    pub alongside_gib: u32,
    /// Manual: indices into the selected disk's partitions.
    /// Every selection must name a distinct partition; home
    /// and swap are optional, root always, ESP on UEFI,
    /// bios_grub (EF02) on BIOS+GPT.
    pub manual_root: Option<usize>,
    pub manual_esp: Option<usize>,
    pub manual_home: Option<usize>,
    pub manual_swap: Option<usize>,
    pub manual_bios_grub: Option<usize>,
    /// Manual home: format it (fresh home) vs keep existing
    /// contents. Default keep; the wizard UI row is main.rs.
    pub manual_home_format: bool,
    pub user: UserAccount,
    /// Optional live-persistence enable plan (separate from the
    /// installed system; see persistence.rs).
    pub persistence: Option<PersistencePlan>,
    pub requirements: Requirements,
    /// Where disks/requirements came from, shown in the UI:
    /// probed from this machine, or labelled demo fallback.
    pub data_source: String,
    /// Probe notes (unknowns, hardware verdicts) shown on
    /// Welcome; empty for demo data.
    pub probe_notes: Vec<String>,
    /// Summary step: user ticked "I understand this erases...".
    pub erase_acknowledged: bool,
}

/// Manual Debug: delegates to `UserAccount`'s redacted Debug
/// for the password fields; everything else is plan data.
impl std::fmt::Debug for InstallerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallerState")
            .field("step", &self.step)
            .field("language", &self.language)
            .field("timezone", &self.timezone)
            .field("keyboard", &self.keyboard)
            .field("disk", &self.disk)
            .field("mode", &self.mode)
            .field("root_fs", &self.root_fs)
            .field("encrypt_root", &self.encrypt_root)
            .field("separate_home", &self.separate_home)
            .field("swap", &self.swap)
            .field("alongside_gib", &self.alongside_gib)
            .field("manual_root", &self.manual_root)
            .field("manual_esp", &self.manual_esp)
            .field("manual_home", &self.manual_home)
            .field("manual_swap", &self.manual_swap)
            .field("manual_bios_grub", &self.manual_bios_grub)
            .field("manual_home_format", &self.manual_home_format)
            .field("user", &self.user)
            .field("requirements", &self.requirements)
            .field("data_source", &self.data_source)
            .field("erase_acknowledged", &self.erase_acknowledged)
            .finish_non_exhaustive()
    }
}

impl Default for InstallerState {
    fn default() -> Self {
        Self::demo()
    }
}

impl InstallerState {
    /// Seeded state for screenshots/QA (labelled demo data).
    pub fn demo() -> Self {
        let mut user = UserAccount {
            full_name: "Demo User".into(),
            username: "demo".into(),
            hostname: "crabby-pc".into(),
            password: "correct-horse-9".into(),
            password_confirm: "correct-horse-9".into(),
            autologin: false,
            admin: true,
        };
        user.username = derive_username(&user.full_name);
        Self {
            step: Step::Welcome,
            language: 0,
            timezone: 0,
            keyboard: 0,
            keyboard_test: String::new(),
            disks: demo_disks(),
            disk: 0,
            mode: PartitionMode::EraseDisk,
            root_fs: RootFs::Ext4,
            encrypt_root: false,
            separate_home: false,
            swap: true,
            alongside_gib: 64,
            manual_root: None,
            manual_esp: None,
            manual_home: None,
            manual_swap: None,
            manual_bios_grub: None,
            manual_home_format: false,
            user,
            persistence: None,
            requirements: Requirements::default(),
            data_source: "demo data (not probed)".into(),
            probe_notes: Vec::new(),
            erase_acknowledged: false,
        }
    }

    pub fn selected_disk(&self) -> Option<&Disk> {
        self.disks.get(self.disk)
    }

    /// Boot partition for the firmware: ESP on UEFI,
    /// bios_grub (EF02, no filesystem, never mounted) on
    /// BIOS+GPT. A BIOS plan with an ESP (or vice versa) is
    /// unbootable, so layout never emits the wrong one.
    fn boot_partition(&self, format: bool, note: &str) -> PlannedPartition {
        if self.requirements.uefi {
            PlannedPartition::new("/boot/efi", ESP_MIB, "fat32", format, note.into())
        } else {
            PlannedPartition::new(
                "bios_grub",
                BIOS_GRUB_MIB,
                "none",
                false,
                "BIOS boot partition (GPT EF02, GRUB core.img)".into(),
            )
        }
    }

    /// Computed partition layout for the current choices, at
    /// MiB precision (`size_mib` is authoritative).
    pub fn layout(&self) -> Vec<PlannedPartition> {
        let Some(disk) = self.selected_disk() else {
            return Vec::new();
        };
        let swap_mib = if self.swap { SWAP_MIB } else { 0 };
        match self.mode {
            PartitionMode::EraseDisk => {
                let total_mib = u64::from(disk.size_gib) * 1024;
                let boot = self.boot_partition(true, "EFI system partition");
                let rest = total_mib.saturating_sub(boot.size_mib + swap_mib);
                let mut parts = vec![boot];
                if self.separate_home && rest > 32 * 1024 {
                    let home = rest / 2;
                    parts.push(PlannedPartition::new(
                        "/",
                        rest - home,
                        self.root_fs.label(),
                        true,
                        root_note(self.encrypt_root),
                    ));
                    parts.push(PlannedPartition::new(
                        "/home",
                        home,
                        self.root_fs.label(),
                        true,
                        "separate home (kept across reinstalls)".into(),
                    ));
                } else {
                    parts.push(PlannedPartition::new(
                        "/",
                        rest,
                        self.root_fs.label(),
                        true,
                        root_note(self.encrypt_root),
                    ));
                }
                if swap_mib > 0 {
                    parts.push(PlannedPartition::new(
                        "swap",
                        swap_mib,
                        "swap",
                        true,
                        "swap".into(),
                    ));
                }
                parts
            }
            PartitionMode::Alongside => {
                let total_mib = u64::from(self.alongside_gib) * 1024;
                let mut parts = Vec::new();
                let mut boot_mib = 0;
                if self.requirements.uefi {
                    // Reused shared ESP: its real size is the
                    // existing fat partition's when probed,
                    // else the ESP_MIB placeholder the helper
                    // re-checks against its own probe.
                    let esp_mib = disk
                        .partitions
                        .iter()
                        .find(|p| matches!(p.fs.as_str(), "fat32" | "vfat"))
                        .map(|p| p.effective_size_mib())
                        .filter(|m| *m > 0)
                        .unwrap_or(ESP_MIB);
                    let mut esp = PlannedPartition::new(
                        "/boot/efi",
                        esp_mib,
                        "fat32",
                        false,
                        "reuse existing EFI partition".into(),
                    );
                    esp.device = disk
                        .partitions
                        .iter()
                        .find(|p| matches!(p.fs.as_str(), "fat32" | "vfat"))
                        .map(|p| p.name.clone());
                    parts.push(esp);
                } else {
                    let boot = self.boot_partition(false, "");
                    boot_mib = boot.size_mib;
                    parts.push(boot);
                }
                parts.push(PlannedPartition::new(
                    "/",
                    total_mib.saturating_sub(boot_mib + swap_mib),
                    self.root_fs.label(),
                    true,
                    format!(
                        "new partition in space freed by shrinking {}",
                        disk.partitions
                            .iter()
                            .max_by_key(|p| p.effective_size_mib())
                            .map(|p| p.name.as_str())
                            .unwrap_or("existing partition")
                    ),
                ));
                if swap_mib > 0 {
                    parts.push(PlannedPartition::new(
                        "swap",
                        swap_mib,
                        "swap",
                        true,
                        "swap".into(),
                    ));
                }
                parts
            }
            PartitionMode::Manual => {
                let mut parts = Vec::new();
                let mut push_existing =
                    |mount: &str, index: Option<usize>, fs: String, format: bool, note: String| {
                        if let Some(i) = index {
                            if let Some(part) = disk.partitions.get(i) {
                                let mut planned = PlannedPartition::new(
                                    mount,
                                    part.effective_size_mib(),
                                    &fs,
                                    format,
                                    format!("{} ({note})", part.name),
                                );
                                planned.device = Some(part.name.clone());
                                parts.push(planned);
                            }
                        }
                    };
                if self.requirements.uefi {
                    let fs = self
                        .manual_esp
                        .and_then(|i| disk.partitions.get(i))
                        .map(|p| p.fs.clone())
                        .unwrap_or_else(|| "fat32".into());
                    push_existing(
                        "/boot/efi",
                        self.manual_esp,
                        fs,
                        false,
                        "existing EFI partition (not formatted)".into(),
                    );
                } else {
                    push_existing(
                        "bios_grub",
                        self.manual_bios_grub,
                        "none".into(),
                        false,
                        "existing BIOS boot partition (EF02)".into(),
                    );
                }
                push_existing(
                    "/",
                    self.manual_root,
                    self.root_fs.label().into(),
                    true,
                    "chosen root partition (will be formatted)".into(),
                );
                let home_fs = if self.manual_home_format {
                    self.root_fs.label().into()
                } else {
                    self.manual_home
                        .and_then(|i| disk.partitions.get(i))
                        .map(|p| p.fs.clone())
                        .unwrap_or_else(|| self.root_fs.label().into())
                };
                push_existing(
                    "/home",
                    self.manual_home,
                    home_fs,
                    self.manual_home_format,
                    if self.manual_home_format {
                        "chosen home partition (will be formatted)".into()
                    } else {
                        "chosen home partition (contents kept)".into()
                    },
                );
                push_existing(
                    "swap",
                    self.manual_swap,
                    "swap".into(),
                    true,
                    "chosen swap partition (mkswap)".into(),
                );
                parts
            }
        }
    }

    /// Validation errors blocking advance from `step`.
    pub fn step_errors(&self, step: Step) -> Vec<String> {
        match step {
            Step::Welcome => {
                if self.requirements.hard_gates_ok() {
                    Vec::new()
                } else {
                    vec!["this machine does not meet the minimum requirements".into()]
                }
            }
            Step::Location | Step::Keyboard => Vec::new(),
            Step::Partitions => self.partition_errors(),
            Step::Users => self.user.errors(),
            Step::Summary => {
                let mut e = self.partition_errors();
                e.extend(self.user.errors());
                if self.mode == PartitionMode::EraseDisk && !self.erase_acknowledged {
                    e.push("tick the erase acknowledgement to continue".into());
                }
                e
            }
            Step::Install | Step::Finished => Vec::new(),
        }
    }

    fn partition_errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        let Some(disk) = self.selected_disk() else {
            return vec!["no disk selected".into()];
        };
        if disk.is_boot_medium {
            e.push(format!(
                "{} is the live boot medium; choose another disk",
                disk.device
            ));
        } else if let Some(refusal) = &disk.refusal {
            e.push(format!("{} refused as target: {refusal}", disk.device));
        }
        if disk.size_gib < MIN_INSTALL_GIB {
            e.push(format!(
                "{} is {} GiB; Crabby Linux needs at least {} GiB",
                disk.device, disk.size_gib, MIN_INSTALL_GIB
            ));
        }
        match self.mode {
            PartitionMode::Alongside => {
                let biggest_mib = disk
                    .partitions
                    .iter()
                    .map(|p| p.effective_size_mib())
                    .max()
                    .unwrap_or(0);
                if self.alongside_gib < MIN_INSTALL_GIB {
                    e.push(format!(
                        "alongside size {} GiB is below the {} GiB minimum",
                        self.alongside_gib, MIN_INSTALL_GIB
                    ));
                }
                if (u64::from(self.alongside_gib) + 16) * 1024 > biggest_mib {
                    e.push(format!(
                        "cannot shrink the largest partition ({} MiB) by {} GiB and leave it usable",
                        biggest_mib, self.alongside_gib
                    ));
                }
                if self.requirements.uefi
                    && !disk
                        .partitions
                        .iter()
                        .any(|p| matches!(p.fs.as_str(), "fat32" | "vfat"))
                {
                    e.push(
                        "alongside UEFI install needs an existing EFI system partition to reuse"
                            .into(),
                    );
                }
            }
            PartitionMode::Manual => {
                // Distinctness across every selection.
                let selections: [(&str, Option<usize>); 5] = [
                    ("root", self.manual_root),
                    ("EFI", self.manual_esp),
                    ("home", self.manual_home),
                    ("swap", self.manual_swap),
                    ("bios_grub", self.manual_bios_grub),
                ];
                for (i, (a_name, a)) in selections.iter().enumerate() {
                    for (b_name, b) in &selections[i + 1..] {
                        if a.is_some() && a == b {
                            e.push(format!(
                                "{a_name} and {b_name} must be different partitions"
                            ));
                        }
                    }
                }
                let check = |e: &mut Vec<String>,
                             label: &str,
                             index: Option<usize>,
                             required: bool|
                 -> Option<&ExistingPartition> {
                    match index {
                        None => {
                            if required {
                                e.push(format!("choose a partition for {label}"));
                            }
                            None
                        }
                        Some(i) => match disk.partitions.get(i) {
                            None => {
                                e.push(format!("{label} partition selection is stale"));
                                None
                            }
                            Some(part) => Some(part),
                        },
                    }
                };
                if let Some(part) = check(&mut e, "/ (root)", self.manual_root, true) {
                    if part.effective_size_mib() < u64::from(MIN_INSTALL_GIB) * 1024 {
                        e.push(format!(
                            "root partition {} is {} MiB; needs at least {} GiB",
                            part.name,
                            part.effective_size_mib(),
                            MIN_INSTALL_GIB
                        ));
                    }
                }
                if self.requirements.uefi {
                    if let Some(part) =
                        check(&mut e, "the EFI system partition", self.manual_esp, true)
                    {
                        if !matches!(part.fs.as_str(), "fat32" | "vfat") {
                            e.push(format!(
                                "EFI partition {} filesystem {:?} is not fat32; choose the existing ESP (it is never reformatted)",
                                part.name, part.fs
                            ));
                        }
                        if part.effective_size_mib() < 256 {
                            e.push(format!(
                                "EFI partition {} is {} MiB; minimum is 256 MiB",
                                part.name,
                                part.effective_size_mib()
                            ));
                        }
                    }
                    if self.manual_bios_grub.is_some() {
                        e.push(
                            "bios_grub selection only applies to BIOS installs; clear it for UEFI"
                                .into(),
                        );
                    }
                } else {
                    if let Some(part) = check(
                        &mut e,
                        "the BIOS boot (bios_grub/EF02) partition",
                        self.manual_bios_grub,
                        true,
                    ) {
                        if part.effective_size_mib() < 1 {
                            e.push(format!(
                                "bios_grub partition {} is {} MiB; GRUB core needs at least 1 MiB",
                                part.name,
                                part.effective_size_mib()
                            ));
                        }
                        if !matches!(part.fs.as_str(), "none" | "unknown" | "") {
                            e.push(format!(
                                "bios_grub partition {} has filesystem {:?}; EF02 partitions carry no filesystem",
                                part.name, part.fs
                            ));
                        }
                    }
                    if self.manual_esp.is_some() {
                        e.push(
                            "EFI selection only applies to UEFI installs; clear it for BIOS".into(),
                        );
                    }
                }
                if let Some(part) = check(&mut e, "/home", self.manual_home, false) {
                    if part.effective_size_mib() < 1024 {
                        e.push(format!(
                            "home partition {} is {} MiB; needs at least 1024 MiB",
                            part.name,
                            part.effective_size_mib()
                        ));
                    }
                    if !self.manual_home_format
                        && !matches!(part.fs.as_str(), "ext4" | "btrfs" | "xfs")
                    {
                        e.push(format!(
                            "home partition {} filesystem {:?} cannot be kept as /home (ext4/btrfs/xfs); format it or choose another",
                            part.name, part.fs
                        ));
                    }
                }
                if let Some(part) = check(&mut e, "swap", self.manual_swap, false) {
                    if part.fs != "swap" {
                        e.push(format!(
                            "swap partition {} filesystem {:?} is not swap; choose an existing swap partition",
                            part.name, part.fs
                        ));
                    }
                    if part.effective_size_mib() < 256 {
                        e.push(format!(
                            "swap partition {} is {} MiB; needs at least 256 MiB",
                            part.name,
                            part.effective_size_mib()
                        ));
                    }
                }
            }
            PartitionMode::EraseDisk => {}
        }
        // Deep geometry/config validation (configgen): overlap,
        // ESP size/fs, duplicate mounts, alongside ESP reformat.
        // Codes already covered above are not repeated.
        {
            let parts = crate::configgen::detailed_partitions(self);
            let report = crate::configgen::validate_partition_plan(self, &parts);
            for issue in report.errors() {
                if !matches!(
                    issue.code,
                    "boot-medium" | "no-disk" | "no-esp" | "no-root" | "no-bios-grub"
                ) {
                    e.push(issue.message.clone());
                }
            }
        }
        if let Some(plan) = &self.persistence {
            let facts = TargetFacts {
                is_boot_medium: self
                    .disks
                    .iter()
                    .any(|d| d.device == plan.device && d.is_boot_medium),
                has_existing_data: true,
                available_gib: self
                    .disks
                    .iter()
                    .find(|d| d.device == plan.device)
                    .map(|d| d.size_gib)
                    .unwrap_or(0),
            };
            // Confirmation is collected at setup time, not in the
            // installer summary; only structural errors block here.
            let report = plan.validate(facts);
            e.extend(
                report
                    .errors
                    .into_iter()
                    .filter(|m| !m.contains("type the device name")),
            );
        }
        e
    }

    pub fn can_advance(&self) -> bool {
        self.step_errors(self.step).is_empty()
    }

    pub fn advance(&mut self) -> Result<(), Vec<String>> {
        let errors = self.step_errors(self.step);
        if !errors.is_empty() {
            return Err(errors);
        }
        let idx = self.step.index();
        if idx + 1 < Step::ALL.len() {
            self.step = Step::ALL[idx + 1];
        }
        Ok(())
    }

    pub fn back(&mut self) -> bool {
        // Never go back once installing/finished (Calamares rule).
        if matches!(self.step, Step::Install | Step::Finished) {
            return false;
        }
        let idx = self.step.index();
        if idx == 0 {
            return false;
        }
        self.step = Step::ALL[idx - 1];
        true
    }

    /// Summary rows for the Summary step / CLI.
    pub fn summary_lines(&self) -> Vec<(String, String)> {
        let disk = self
            .selected_disk()
            .map(|d| {
                // Show the serial identity the manifest will
                // seal, when the probe found one; demo and
                // no-serial output is unchanged.
                match d.serial.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(serial) => format!(
                        "{} ({}, {} GiB, serial {})",
                        d.device, d.model, d.size_gib, serial
                    ),
                    None => format!("{} ({}, {} GiB)", d.device, d.model, d.size_gib),
                }
            })
            .unwrap_or_else(|| "none".into());
        let layout = self
            .layout()
            .iter()
            .map(|p| {
                let size = if p.effective_size_mib() < 1024 {
                    format!("{} MiB", p.effective_size_mib())
                } else {
                    format!("{} GiB", p.effective_size_mib() / 1024)
                };
                format!(
                    "{} {} {}{}",
                    p.mount,
                    size,
                    p.fs,
                    if p.format { " (format)" } else { "" }
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        let mut rows = vec![
            (
                "Language".into(),
                format!(
                    "{} ({})",
                    LANGUAGES[self.language.min(7)].0,
                    LANGUAGES[self.language.min(7)].1
                ),
            ),
            ("Time zone".into(), TIMEZONES[self.timezone.min(7)].1.into()),
            (
                "Keyboard".into(),
                format!(
                    "{} ({})",
                    KEYBOARDS[self.keyboard.min(6)].0,
                    KEYBOARDS[self.keyboard.min(6)].1
                ),
            ),
            ("Install mode".into(), self.mode.title().into()),
            ("Disk".into(), disk),
            ("Layout".into(), layout),
            (
                "Encryption".into(),
                if self.encrypt_root {
                    "LUKS on root (passphrase at boot)".into()
                } else {
                    "none".into()
                },
            ),
            (
                "User".into(),
                format!(
                    "{} ({}){}",
                    self.user.full_name,
                    self.user.username,
                    if self.user.admin {
                        ", administrator"
                    } else {
                        ""
                    }
                ),
            ),
            ("Computer name".into(), self.user.hostname.clone()),
            (
                "Autologin".into(),
                if self.user.autologin {
                    "on".into()
                } else {
                    "off".into()
                },
            ),
        ];
        if let Some(plan) = &self.persistence {
            rows.push((
                "Live persistence".into(),
                format!(
                    "{} GiB on {}, {} (home-only, opt-in boot entry)",
                    plan.size_gib,
                    plan.device,
                    match plan.encryption {
                        Encryption::Luks => "LUKS",
                        Encryption::None => "unencrypted",
                    }
                ),
            ));
        }
        rows
    }

    /// Build the Calamares-style job plan. Fails with the same
    /// errors the Summary step shows.
    pub fn build_plan(&self) -> Result<InstallPlan, Vec<String>> {
        let errors = self.step_errors(Step::Summary);
        if !errors.is_empty() {
            return Err(errors);
        }
        let disk = self.selected_disk().unwrap();
        let mut jobs: Vec<Job> = Vec::new();
        let mut job =
            |module: &str, title: String, detail: String, destructive: bool, weight: u32| {
                jobs.push(Job {
                    module: module.into(),
                    title,
                    detail,
                    destructive,
                    weight,
                });
            };
        match self.mode {
            PartitionMode::EraseDisk => job(
                "partition",
                format!("Erase {} and create the layout", disk.device),
                self.layout()
                    .iter()
                    .map(|p| format!("{} {} MiB {}", p.mount, p.effective_size_mib(), p.fs))
                    .collect::<Vec<_>>()
                    .join(", "),
                true,
                10,
            ),
            PartitionMode::Alongside => job(
                "partition",
                format!(
                    "Shrink existing partition, create {} GiB for Crabby Linux",
                    self.alongside_gib
                ),
                format!("on {}", disk.device),
                true,
                12,
            ),
            PartitionMode::Manual => job(
                "partition",
                "Format the chosen partitions (root, home/swap as selected; ESP/bios_grub never)"
                    .into(),
                self.layout()
                    .iter()
                    .map(|p| format!("{} -> {}", p.note, p.mount))
                    .collect::<Vec<_>>()
                    .join(", "),
                true,
                8,
            ),
        }
        if self.encrypt_root {
            job(
                "luks",
                "LUKS-encrypt the root partition".into(),
                "passphrase asked twice, never stored".into(),
                true,
                4,
            );
        }
        job(
            "mount",
            "Mount target partitions".into(),
            self.layout()
                .iter()
                .filter(|p| p.mount != "bios_grub")
                .map(|p| p.mount.clone())
                .collect::<Vec<_>>()
                .join(", "),
            false,
            2,
        );
        job(
            "unpackfs",
            "Copy the Crabby Linux system image".into(),
            "Debian base + Crabby suite (catalog: packaging/suite-apps.tsv)".into(),
            false,
            45,
        );
        job(
            "machineid",
            "Generate machine ID".into(),
            "/etc/machine-id".into(),
            false,
            1,
        );
        job(
            "fstab",
            "Write /etc/fstab".into(),
            "by UUID, root + EFI + swap".into(),
            false,
            1,
        );
        job(
            "locale",
            "Set language and time zone".into(),
            format!(
                "{} / {}",
                LANGUAGES[self.language.min(7)].1,
                TIMEZONES[self.timezone.min(7)].1
            ),
            false,
            2,
        );
        job(
            "keyboard",
            "Set keyboard layout".into(),
            KEYBOARDS[self.keyboard.min(6)].1.into(),
            false,
            1,
        );
        job(
            "users",
            format!(
                "Create user {} ({})",
                self.user.username, self.user.full_name
            ),
            format!(
                "hostname {}, admin {}, autologin {}",
                self.user.hostname, self.user.admin, self.user.autologin
            ),
            false,
            3,
        );
        job(
            "displaymanager",
            "Configure LightDM + Crabby session".into(),
            "first-boot wizard runs once for the new user".into(),
            false,
            2,
        );
        job(
            "grub",
            "Install GRUB bootloader".into(),
            if self.requirements.uefi {
                "UEFI, EFI system partition".into()
            } else {
                "BIOS, GPT bios_grub (EF02) core + protective-MBR boot code".into()
            },
            true,
            6,
        );
        if let Some(plan) = &self.persistence {
            job(
                "persistence",
                "Set up live persistence (opt-in boot entry)".into(),
                format!(
                    "{} GiB on {}, home-only union, {}",
                    plan.size_gib,
                    plan.device,
                    plan.encryption.boot_value()
                ),
                true,
                5,
            );
        }
        job(
            "umount",
            "Unmount and finish".into(),
            "sync, unmount target".into(),
            false,
            2,
        );
        Ok(InstallPlan { jobs })
    }
}

fn root_note(encrypt: bool) -> String {
    if encrypt {
        "root (LUKS encrypted)".into()
    } else {
        "root".into()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    pub module: String,
    pub title: String,
    pub detail: String,
    pub destructive: bool,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstallPlan {
    pub jobs: Vec<Job>,
}

impl InstallPlan {
    pub fn total_weight(&self) -> u32 {
        // Saturating: hostile job weights must not overflow
        // (panic in debug, wrap to a small total in release).
        self.jobs
            .iter()
            .fold(0u32, |acc, j| acc.saturating_add(j.weight))
    }

    /// Deterministic dry-run log: what would happen, in order,
    /// with destructive jobs flagged. Writes nothing.
    pub fn dry_run_log(&self) -> Vec<String> {
        let mut lines =
            vec!["DRY RUN: no disk will be opened, partitioned, formatted or written.".into()];
        for (i, j) in self.jobs.iter().enumerate() {
            lines.push(format!(
                "[{}/{}] {}{}: {} — {}",
                i + 1,
                self.jobs.len(),
                j.module,
                if j.destructive { " (DESTRUCTIVE)" } else { "" },
                j.title,
                j.detail
            ));
        }
        lines.push("DRY RUN complete: plan is valid, nothing was changed.".into());
        lines
    }

    /// The prototype never executes for real.
    pub fn execute_real(&self) -> Result<(), String> {
        Err("prototype: real installation is refused until the privileged helper, QEMU install test and real-hardware gates in docs/DISTRO_INSTALLER.md pass".into())
    }

    pub fn to_json(&self, state: &InstallerState) -> String {
        let summary: Vec<String> = state
            .summary_lines()
            .iter()
            .map(|(k, v)| {
                format!(
                    "    {}: {}",
                    json_str(&k.to_ascii_lowercase().replace(' ', "_")),
                    json_str(v)
                )
            })
            .collect();
        let jobs: Vec<String> = self
            .jobs
            .iter()
            .map(|j| {
                format!(
                    "    {{\"module\": {}, \"title\": {}, \"detail\": {}, \"destructive\": {}, \"weight\": {}}}",
                    json_str(&j.module),
                    json_str(&j.title),
                    json_str(&j.detail),
                    j.destructive,
                    j.weight
                )
            })
            .collect();
        format!(
            "{{\n  \"prototype\": true,\n  \"dry_run\": true,\n  \"summary\": {{\n{}\n  }},\n  \"jobs\": [\n{}\n  ]\n}}\n",
            summary.join(",\n"),
            jobs.join(",\n")
        )
    }
}

pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || is_format_char(c) => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Simulated install progress over a plan (Install step).
#[derive(Debug, Clone)]
pub struct Progress {
    pub plan: InstallPlan,
    /// 0..=total_weight
    pub done_weight: f32,
}

impl Progress {
    pub fn new(plan: InstallPlan) -> Self {
        Self {
            plan,
            done_weight: 0.0,
        }
    }
    pub fn fraction(&self) -> f32 {
        let total = self.plan.total_weight() as f32;
        if total <= 0.0 || !self.done_weight.is_finite() {
            // An empty/zero-weight plan has done nothing;
            // reporting 100% would be a false-ready.
            0.0
        } else {
            (self.done_weight / total).clamp(0.0, 1.0)
        }
    }
    pub fn is_done(&self) -> bool {
        self.fraction() >= 1.0
    }
    /// Advance by `weight` units; returns the current job.
    pub fn advance(&mut self, weight: f32) -> Option<&Job> {
        // Non-finite/negative weights never move progress:
        // NaN.min(total) is total in Rust, which would
        // silently complete the install bar.
        if weight.is_finite() && weight > 0.0 && self.done_weight.is_finite() {
            self.done_weight = (self.done_weight + weight).min(self.plan.total_weight() as f32);
        }
        self.current_job()
    }
    pub fn current_job(&self) -> Option<&Job> {
        let mut acc = 0.0f32;
        for j in &self.plan.jobs {
            acc += j.weight as f32;
            if self.done_weight < acc {
                return Some(j);
            }
        }
        self.plan.jobs.last()
    }
    pub fn completed_jobs(&self) -> usize {
        let mut acc = 0.0f32;
        let mut n = 0;
        for j in &self.plan.jobs {
            acc += j.weight as f32;
            if self.done_weight >= acc {
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> InstallerState {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        s
    }

    #[test]
    fn step_walk_respects_validation_and_install_lock() {
        let mut s = InstallerState::demo();
        assert_eq!(s.step, Step::Welcome);
        assert!(!s.back());
        s.advance().unwrap();
        assert_eq!(s.step, Step::Location);
        assert!(s.back());
        s.step = Step::Install;
        assert!(!s.back(), "no going back once installing");
        s.step = Step::Finished;
        assert!(!s.back());
    }

    #[test]
    fn boot_medium_and_small_disk_are_refused() {
        let mut s = ready();
        s.disk = 2; // USB live medium
        let errors = s.step_errors(Step::Partitions);
        assert!(
            errors.iter().any(|e| e.contains("boot medium")),
            "{errors:?}"
        );
        assert!(s.build_plan().is_err());
    }

    #[test]
    fn erase_layout_sums_to_disk() {
        let s = ready();
        let layout = s.layout();
        let total: u32 = layout.iter().map(|p| p.size_gib).sum();
        assert_eq!(total, 512);
        assert_eq!(layout[0].mount, "/boot/efi");
        assert!(layout.iter().any(|p| p.mount == "/" && p.format));
        let mut s2 = ready();
        s2.separate_home = true;
        let layout2 = s2.layout();
        // MiB is authoritative (odd GiB split floors in GiB).
        assert_eq!(layout2.iter().map(|p| p.size_mib).sum::<u64>(), 512 * 1024);
        assert!(layout2.iter().any(|p| p.mount == "/home"));
    }

    #[test]
    fn alongside_and_manual_validation() {
        let mut s = ready();
        s.mode = PartitionMode::Alongside;
        s.alongside_gib = 8;
        assert!(!s.step_errors(Step::Partitions).is_empty(), "too small");
        s.alongside_gib = 500;
        assert!(
            !s.step_errors(Step::Partitions).is_empty(),
            "cannot shrink that far"
        );
        s.alongside_gib = 64;
        assert!(s.step_errors(Step::Partitions).is_empty());
        assert!(!s.layout()[0].format, "EFI reused, not formatted");

        s.mode = PartitionMode::Manual;
        s.swap = false;
        assert!(
            !s.step_errors(Step::Partitions).is_empty(),
            "no root chosen"
        );
        s.manual_root = Some(2); // 111 GiB ext4
        assert!(
            !s.step_errors(Step::Partitions).is_empty(),
            "UEFI needs ESP"
        );
        s.manual_esp = Some(0);
        assert!(
            s.step_errors(Step::Partitions).is_empty(),
            "{:?}",
            s.step_errors(Step::Partitions)
        );
        s.manual_esp = Some(2);
        assert!(!s.step_errors(Step::Partitions).is_empty(), "root != EFI");
    }

    #[test]
    fn user_validation_rules() {
        assert_eq!(derive_username("Roshan Kumar Singh"), "roshan");
        assert_eq!(derive_username("  9lives Cat"), "lives");
        assert!(valid_username("roshan_1"));
        assert!(!valid_username("Root"));
        assert!(!valid_username("root"));
        assert!(!valid_username("crabby"));
        assert!(!valid_username("9bob"));
        assert!(valid_hostname("crabby-pc"));
        assert!(!valid_hostname("-bad"));
        assert!(!valid_hostname("bad_name"));
        assert_eq!(password_strength(""), 0);
        assert_eq!(password_strength("password"), 1);
        assert!(password_strength("correct-horse-9") >= 2);
        assert_eq!(password_strength("Tr0ub4dor&3xtra"), 4);
        // Length/classes alone must not launder a repeated or
        // common-derived password into autologin-ready strength.
        for weak in [
            "aaaaaaaaaaaa",
            "abcabcabcabc",
            "password1234",
            "Password1!",
            "qwerty123456",
        ] {
            assert!(password_strength(weak) < 2, "{weak}");
        }

        let mut u = UserAccount::default();
        assert!(!u.errors().is_empty());
        u.full_name = "Demo User".into();
        u.username = "demo".into();
        u.password = "correct-horse-9".into();
        u.password_confirm = "different-9".into();
        assert!(u.errors().iter().any(|e| e.contains("do not match")));
        u.password_confirm = u.password.clone();
        assert!(u.errors().is_empty());
        u.autologin = true;
        u.password = "weakweak".into();
        u.password_confirm = "weakweak".into();
        assert!(u.errors().iter().any(|e| e.contains("autologin")));
    }

    #[test]
    fn proof78_user_fields_cannot_forge_account_or_password() {
        // GECOS/passwd injection and display forgery via full_name.
        for bad in [
            "Evil:root:0:0",
            "Evil,room,1",
            "Evil\nroot:x:0:0",
            "Evil\u{202e}nimda",
            "-oProxyCommand",
            "  ",
        ] {
            let mut u = UserAccount::default();
            u.full_name = bad.into();
            u.username = "demo".into();
            u.hostname = "crabby-pc".into();
            u.password = "correct-horse-9".into();
            u.password_confirm = u.password.clone();
            assert!(!u.errors().is_empty(), "full_name {bad:?} accepted");
        }
        // Password: control chars break shadow/chpasswd shapes;
        // 4 multibyte chars are 8 bytes but not 8 characters.
        for bad in [
            "correct\nhorse-9",
            "correct\rhorse-9",
            "correct\0horse-9",
            "éééé",
        ] {
            let mut u = UserAccount::default();
            u.full_name = "Demo User".into();
            u.username = "demo".into();
            u.hostname = "crabby-pc".into();
            u.password = bad.into();
            u.password_confirm = bad.into();
            assert!(!u.errors().is_empty(), "password {bad:?} accepted");
        }
        // Sequences / keyboard walks / leet-common earn no
        // autologin-ready strength; multibyte length is chars.
        for weak in [
            "abcdefghijkl",
            "123456789012",
            "qwertyuiop[]",
            "P@ssw0rd!234",
            "éééééé",
        ] {
            assert!(password_strength(weak) < 2, "{weak} scored strong");
        }
        // Derived username must never be a reserved account.
        assert_eq!(derive_username("Root Admin"), "");
        assert_eq!(derive_username("Crabby User"), "");
        assert_eq!(derive_username("Sudo User"), "");
        // Canonical JSON: format/bidi/DEL/line-separator escaped.
        assert_eq!(
            json_str("a\u{202e}b\u{7f}c\u{2028}d\u{feff}"),
            "\"a\\u202eb\\u007fc\\u2028d\\ufeff\""
        );
    }

    #[test]
    fn summary_requires_erase_acknowledgement() {
        let mut s = InstallerState::demo();
        assert!(s
            .step_errors(Step::Summary)
            .iter()
            .any(|e| e.contains("acknowledgement")));
        s.erase_acknowledged = true;
        assert!(s.step_errors(Step::Summary).is_empty());
        s.mode = PartitionMode::Alongside;
        s.erase_acknowledged = false;
        assert!(
            s.step_errors(Step::Summary).is_empty(),
            "alongside needs no erase ack"
        );
    }

    #[test]
    fn plan_is_calamares_shaped_dry_run_only() {
        let s = ready();
        let plan = s.build_plan().unwrap();
        let modules: Vec<&str> = plan.jobs.iter().map(|j| j.module.as_str()).collect();
        assert_eq!(
            modules,
            [
                "partition",
                "mount",
                "unpackfs",
                "machineid",
                "fstab",
                "locale",
                "keyboard",
                "users",
                "displaymanager",
                "grub",
                "umount"
            ]
        );
        assert!(plan.jobs[0].destructive);
        assert!(plan.execute_real().is_err());
        let log = plan.dry_run_log();
        assert!(log[0].contains("DRY RUN"));
        assert!(log.iter().any(|l| l.contains("DESTRUCTIVE")));
        let json = plan.to_json(&s);
        assert!(json.contains("\"dry_run\": true"));
        assert!(json.contains("\"module\": \"unpackfs\""));
        // Password must never leak into summary/plan/json.
        assert!(!json.contains("correct-horse"));
        assert!(!log.join("\n").contains("correct-horse"));
    }

    #[test]
    fn persistence_option_joins_plan_and_validates() {
        let mut s = ready();
        s.persistence = Some(PersistencePlan {
            device: "/dev/sdb".into(), // the boot medium: refused
            ..Default::default()
        });
        assert!(!s.step_errors(Step::Partitions).is_empty());
        s.persistence = Some(PersistencePlan {
            device: "/dev/sda".into(),
            size_gib: 16,
            ..Default::default()
        });
        assert!(s.step_errors(Step::Partitions).is_empty());
        let plan = s.build_plan().unwrap();
        assert!(plan.jobs.iter().any(|j| j.module == "persistence"));
        assert!(s
            .summary_lines()
            .iter()
            .any(|(k, v)| k == "Live persistence" && v.contains("LUKS")));
    }

    #[test]
    fn summary_disk_row_shows_serial_only_when_probed() {
        // Demo/no-serial output is pinned unchanged
        // (screenshot fixtures render this row).
        let s = InstallerState::demo();
        let disk_row = |s: &InstallerState| {
            s.summary_lines()
                .into_iter()
                .find(|(k, _)| k == "Disk")
                .map(|(_, v)| v)
                .unwrap()
        };
        assert_eq!(disk_row(&s), "/dev/nvme0n1 (Demo NVMe SSD, 512 GiB)");

        // A probed serial is shown: it is the identity the
        // manifest seals, so the user confirms it here.
        let mut s = InstallerState::demo();
        s.disks[0].serial = Some("S3Z9NB0K123456".into());
        assert_eq!(
            disk_row(&s),
            "/dev/nvme0n1 (Demo NVMe SSD, 512 GiB, serial S3Z9NB0K123456)"
        );

        // An empty serial is not an identity; row unchanged.
        s.disks[0].serial = Some(String::new());
        assert_eq!(disk_row(&s), "/dev/nvme0n1 (Demo NVMe SSD, 512 GiB)");
    }

    #[test]
    fn progress_advances_through_jobs() {
        let plan = ready().build_plan().unwrap();
        let mut p = Progress::new(plan);
        assert_eq!(p.fraction(), 0.0);
        assert_eq!(p.current_job().unwrap().module, "partition");
        p.advance(10_000.0);
        assert!(p.is_done());
        assert_eq!(p.completed_jobs(), p.plan.jobs.len());
    }

    #[test]
    fn requirements_hard_gates() {
        let mut r = Requirements::default();
        assert!(r.hard_gates_ok());
        r.ram_gib = 2;
        assert!(!r.hard_gates_ok());
        assert_eq!(r.checks().len(), 5);
    }
    #[test]
    fn reserved_usernames_shared_list() {
        for name in [
            "root",
            "sudo",
            "admin",
            "crabby",
            "daemon",
            "www-data",
            "systemd-network",
            "systemd-foo",
            "polkitd",
            "nobody",
        ] {
            assert!(!valid_username(name), "{name} must be reserved");
            assert!(is_reserved_username(name));
        }
        assert!(valid_username("roshan"));
        assert!(valid_username("demo_user-1"));
    }

    #[test]
    fn debug_redacts_passwords_without_length() {
        let s = ready();
        let user_dbg = format!("{:?}", s.user);
        let state_dbg = format!("{s:?}");
        for dbg in [&user_dbg, &state_dbg] {
            assert!(!dbg.contains("correct-horse"), "{dbg}");
            assert!(dbg.contains("<redacted>"), "{dbg}");
            // No exact-length leak either.
            assert!(!dbg.contains("15"), "{dbg}");
        }
    }

    #[test]
    fn manual_mib_precision_home_and_swap() {
        let mut s = ready();
        s.mode = PartitionMode::Manual;
        s.swap = false;
        // 512 MiB ESP (floors to 0 GiB), 64 GiB root,
        // 32 GiB home, 4 GiB swap.
        s.disks[0].partitions = vec![
            ExistingPartition::new("/dev/nvme0n1p1", 512, "fat32", "EFI", ""),
            ExistingPartition::new("/dev/nvme0n1p2", 64 * 1024, "ext4", "root", ""),
            ExistingPartition::new("/dev/nvme0n1p3", 32 * 1024, "ext4", "home", ""),
            ExistingPartition::new("/dev/nvme0n1p4", 4096, "swap", "swap", ""),
        ];
        assert_eq!(s.disks[0].partitions[0].size_gib, 0);
        s.manual_esp = Some(0);
        s.manual_root = Some(1);
        s.manual_home = Some(2);
        s.manual_swap = Some(3);
        assert!(
            s.step_errors(Step::Partitions).is_empty(),
            "{:?}",
            s.step_errors(Step::Partitions)
        );
        let layout = s.layout();
        let mounts: Vec<&str> = layout.iter().map(|p| p.mount.as_str()).collect();
        assert_eq!(mounts, ["/boot/efi", "/", "/home", "swap"]);
        assert_eq!(layout[0].size_mib, 512);
        assert_eq!(layout[0].device.as_deref(), Some("/dev/nvme0n1p1"));
        assert!(!layout[2].format, "home kept by default");
        assert!(layout[3].format, "swap gets mkswap");
        // Distinctness and fs checks.
        s.manual_home = Some(1);
        assert!(s
            .step_errors(Step::Partitions)
            .iter()
            .any(|e| e.contains("different partitions")));
        s.manual_home = Some(2);
        s.manual_swap = Some(2);
        assert!(!s.step_errors(Step::Partitions).is_empty());
        s.manual_swap = Some(3);
        s.disks[0].partitions[3].fs = "ext4".into();
        assert!(s
            .step_errors(Step::Partitions)
            .iter()
            .any(|e| e.contains("not swap")));
        s.disks[0].partitions[3].fs = "swap".into();
        s.disks[0].partitions[2].fs = "ntfs".into();
        assert!(s
            .step_errors(Step::Partitions)
            .iter()
            .any(|e| e.contains("cannot be kept")));
        s.manual_home_format = true;
        assert!(s.step_errors(Step::Partitions).is_empty());
        assert!(s.layout()[2].format);
    }

    #[test]
    fn bios_erase_and_manual_layouts_use_bios_grub() {
        let mut s = ready();
        s.requirements.uefi = false;
        let layout = s.layout();
        assert_eq!(layout[0].mount, "bios_grub");
        assert_eq!(layout[0].size_mib, BIOS_GRUB_MIB);
        assert!(!layout.iter().any(|p| p.mount == "/boot/efi"));
        let total_mib: u64 = layout.iter().map(|p| p.size_mib).sum();
        assert_eq!(total_mib, 512 * 1024);
        assert!(
            s.step_errors(Step::Partitions).is_empty(),
            "{:?}",
            s.step_errors(Step::Partitions)
        );
        // Manual BIOS needs an EF02 selection, not an ESP.
        s.mode = PartitionMode::Manual;
        s.swap = false;
        s.disks[0].partitions = vec![
            ExistingPartition::new("/dev/nvme0n1p1", 2, "none", "", ""),
            ExistingPartition::new("/dev/nvme0n1p2", 64 * 1024, "ext4", "root", ""),
        ];
        s.manual_root = Some(1);
        assert!(s
            .step_errors(Step::Partitions)
            .iter()
            .any(|e| e.contains("bios_grub")));
        s.manual_bios_grub = Some(0);
        assert!(
            s.step_errors(Step::Partitions).is_empty(),
            "{:?}",
            s.step_errors(Step::Partitions)
        );
        assert_eq!(s.layout()[0].mount, "bios_grub");
    }

    #[test]
    fn hostile_progress_and_alongside_do_not_overflow_or_false_complete() {
        // Empty plan is not done; NaN/inf/negative advances
        // never complete the bar.
        let p = Progress::new(InstallPlan { jobs: Vec::new() });
        assert_eq!(p.fraction(), 0.0);
        assert!(!p.is_done());
        let plan = InstallPlan {
            jobs: vec![Job {
                module: "partition".into(),
                title: "t".into(),
                detail: "d".into(),
                destructive: true,
                weight: u32::MAX,
            }],
        };
        assert_eq!(plan.total_weight(), u32::MAX);
        let mut p = Progress::new(plan);
        p.advance(f32::NAN);
        p.advance(f32::INFINITY);
        p.advance(-5.0);
        assert_eq!(p.fraction(), 0.0);
        // Alongside size at u32::MAX: validation refuses,
        // never overflows alongside_gib + 16.
        let mut s = ready();
        s.mode = PartitionMode::Alongside;
        s.alongside_gib = u32::MAX;
        assert!(!s.step_errors(Step::Partitions).is_empty());
        assert_eq!(
            ExistingPartition::new("/dev/sda1", u64::MAX, "ext4", "", "").size_gib,
            u32::MAX
        );
    }
}
