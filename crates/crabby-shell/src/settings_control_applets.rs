//! Crabby classic Control Panel applets registry: a pure model
//! (no I/O, no new dependencies, no process execution) cataloguing
//! the classic Windows Control Panel / MMC applets users look for
//! by name, mapping each one honestly to its Crabby equivalent —
//! a sibling binary (`crabby-devmgr`, `crabby-services`, ...), a
//! Settings page deep-link, a collection view of this registry,
//! or an explicit not-implemented with the reason — and modelling
//! the Category / Large icons / Small icons views, search with
//! ranking, favourites/recent, a Credential Manager *metadata*
//! model (never secret values), and agent list/search/launch-plan
//! actions that are deny-by-default and always audited.
//!
//! Honesty rules, same as the sibling `settings_*.rs` modules:
//! this module decides and validates; it never spawns a process,
//! opens a window, reads a credential, or touches the filesystem.
//! [`plan_launch`] returns a shell-free argv / deep-link plan that
//! the shell integrator may execute after its own confirmation UI;
//! there is deliberately no `execute` method anywhere in this file.
//! Status values distinguish a shipped sibling binary from a
//! pure-model Settings page whose UI wiring is still pending, so
//! the catalogue can never claim coverage it does not have.
//!
//! Wiring (done in the shell): the catalogue renders as
//! registry rows under Default Apps > Control Panel, activation
//! routes through [`plan_launch`] carrying
//! `requires_confirmation` + page + anchor into the shell's
//! pending-confirm dialog (admin applets and Credential
//! Manager) and anchor scroll/focus, and [`UserState`] persists
//! in the settings file. The Category / Large icons / Small
//! icons views ([`category_view`] / [`icon_view`] /
//! [`layout_for`]) remain the layout model for a dedicated
//! Control Panel surface. See `docs/CONTROL_PANEL_APPLETS.md`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// ---------------------------------------------------------------- errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppletsError {
    UnknownApplet(String),
    /// Caller tried to add arguments / a program the registry did
    /// not itself produce. Launch plans are registry-authored only.
    UnsafeLaunch(String),
    /// Applet exists but has no Crabby equivalent yet.
    NotImplemented {
        applet: String,
        reason: String,
    },
    InvalidCredentialMeta(String),
    DuplicateCredential(String),
    CredentialNotFound(String),
    InvalidState(String),
    AgentDenied {
        action: AgentAction,
        decision: AgentDecision,
    },
    InvalidAgentConfig(Vec<String>),
}

impl fmt::Display for AppletsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppletsError::UnknownApplet(id) => write!(f, "unknown applet: {id}"),
            AppletsError::UnsafeLaunch(why) => write!(f, "refused launch plan: {why}"),
            AppletsError::NotImplemented { applet, reason } => {
                write!(f, "{applet} has no Crabby equivalent yet: {reason}")
            }
            AppletsError::InvalidCredentialMeta(why) => {
                write!(f, "invalid credential metadata: {why}")
            }
            AppletsError::DuplicateCredential(id) => {
                write!(f, "credential entry already exists: {id}")
            }
            AppletsError::CredentialNotFound(id) => {
                write!(f, "credential entry not found: {id}")
            }
            AppletsError::InvalidState(why) => write!(f, "invalid saved state: {why}"),
            AppletsError::AgentDenied { action, decision } => {
                write!(f, "agent action {} -> {:?}", action.label(), decision)
            }
            AppletsError::InvalidAgentConfig(errs) => {
                write!(f, "invalid agent configuration: {}", errs.join("; "))
            }
        }
    }
}

impl std::error::Error for AppletsError {}

pub type AppletsResult<T> = Result<T, AppletsError>;

// ------------------------------------------------------------- categories

/// The eight classic Control Panel categories, in classic order.
/// Administrative Tools is not a ninth category in classic
/// Windows; it is a collection (see the `admin-tools` applet and
/// the `admin` flag), modelled the same way here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    SystemAndSecurity,
    NetworkAndInternet,
    HardwareAndSound,
    Programs,
    UserAccounts,
    AppearanceAndPersonalization,
    ClockAndRegion,
    EaseOfAccess,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::SystemAndSecurity,
        Category::NetworkAndInternet,
        Category::HardwareAndSound,
        Category::Programs,
        Category::UserAccounts,
        Category::AppearanceAndPersonalization,
        Category::ClockAndRegion,
        Category::EaseOfAccess,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::SystemAndSecurity => "System and Security",
            Category::NetworkAndInternet => "Network and Internet",
            Category::HardwareAndSound => "Hardware and Sound",
            Category::Programs => "Programs",
            Category::UserAccounts => "User Accounts",
            Category::AppearanceAndPersonalization => "Appearance and Personalization",
            Category::ClockAndRegion => "Clock and Region",
            Category::EaseOfAccess => "Ease of Access",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Category::SystemAndSecurity => "system-and-security",
            Category::NetworkAndInternet => "network-and-internet",
            Category::HardwareAndSound => "hardware-and-sound",
            Category::Programs => "programs",
            Category::UserAccounts => "user-accounts",
            Category::AppearanceAndPersonalization => "appearance-and-personalization",
            Category::ClockAndRegion => "clock-and-region",
            Category::EaseOfAccess => "ease-of-access",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.slug() == slug)
    }
}

// ----------------------------------------------------------------- status

/// How real the Crabby equivalent is today. Ordered best-first;
/// [`Status::is_mapped`] is the coverage numerator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// A sibling binary crate exists in the workspace.
    Available,
    /// Equivalent exists but covers only part of the classic applet.
    Partial,
    /// Pure-model Settings page exists (`settings_*.rs`); the
    /// rendered UI / system wiring is still pending integration.
    ModelOnly,
    /// No equivalent. The mapping carries the honest reason.
    NotImplemented,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Available => "Available",
            Status::Partial => "Partial",
            Status::ModelOnly => "Model only (UI wiring pending)",
            Status::NotImplemented => "Not implemented",
        }
    }

    pub fn is_mapped(self) -> bool {
        !matches!(self, Status::NotImplemented)
    }
}

// ---------------------------------------------------------------- mapping

/// Where an applet goes in Crabby. All payloads are `&'static`
/// registry-authored constants — never caller-supplied strings —
/// which is what makes the launch-plan safety argument tractable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// Sibling binary in the suite, with fixed registry argv.
    Sibling {
        program: &'static str,
        args: &'static [&'static str],
    },
    /// Settings page deep-link: `crabby://settings/<page>#<anchor>`.
    Settings {
        page: &'static str,
        anchor: &'static str,
    },
    /// A filtered view of this registry itself (e.g. admin tools).
    Collection { filter: &'static str },
    /// Honest gap; payload is the user-visible reason / plan.
    NotImplemented { reason: &'static str },
}

impl Mapping {
    pub fn describe(&self) -> String {
        match self {
            Mapping::Sibling { program, args } => {
                if args.is_empty() {
                    program.to_string()
                } else {
                    format!("{program} {}", args.join(" "))
                }
            }
            Mapping::Settings { page, anchor } => {
                format!("Settings > {page}#{anchor}")
            }
            Mapping::Collection { filter } => format!("Control Panel collection: {filter}"),
            Mapping::NotImplemented { reason } => format!("not implemented: {reason}"),
        }
    }
}

// ----------------------------------------------------------------- applet

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applet {
    /// Stable slug, e.g. `programs-and-features`. Never rename:
    /// favourites/recent and deep-links key on it.
    pub id: &'static str,
    /// Classic display name users search for.
    pub name: &'static str,
    pub category: Category,
    /// Extra search terms (synonyms, task phrases).
    pub keywords: &'static [&'static str],
    pub description: &'static str,
    /// Classic Windows reference (`appwiz.cpl`, `devmgmt.msc`, ...)
    /// shown as a familiarity hint and searchable. Never executed.
    pub windows_ref: &'static str,
    pub status: Status,
    pub mapping: Mapping,
    /// Classic applet needs elevation / is an admin tool. Drives
    /// the confirmation requirement on the launch plan.
    pub admin: bool,
}

const fn sib(program: &'static str) -> Mapping {
    Mapping::Sibling { program, args: &[] }
}
const fn sib_args(program: &'static str, args: &'static [&'static str]) -> Mapping {
    Mapping::Sibling { program, args }
}
const fn page(page: &'static str, anchor: &'static str) -> Mapping {
    Mapping::Settings { page, anchor }
}
#[allow(dead_code)]
const fn gap(reason: &'static str) -> Mapping {
    Mapping::NotImplemented { reason }
}

use Category::*;
use Status::*;

/// The catalogue. Order here is declaration order only; every view
/// sorts deterministically (category order, then name).
pub const APPLETS: &[Applet] = &[
    // ------------------------------------------ System and Security
    Applet {
        id: "system",
        name: "System",
        category: SystemAndSecurity,
        keywords: &[
            "about",
            "device specifications",
            "ram",
            "processor",
            "computer name",
        ],
        description: "Device specifications, name, and system summary",
        windows_ref: "sysdm.cpl",
        status: ModelOnly,
        mapping: page("system-update", "about"),
        admin: false,
    },
    Applet {
        id: "advanced-system-settings",
        name: "Advanced System Settings",
        category: SystemAndSecurity,
        keywords: &[
            "environment variables",
            "performance options",
            "startup and recovery",
            "user profiles",
        ],
        description: "Performance, environment variables, startup and recovery",
        windows_ref: "sysdm.cpl (Advanced)",
        status: ModelOnly,
        mapping: page("advanced", "environment-variables"),
        admin: true,
    },
    Applet {
        id: "windows-security",
        name: "Windows Security",
        category: SystemAndSecurity,
        keywords: &[
            "defender",
            "antivirus",
            "security center",
            "virus protection",
        ],
        description: "Security centre: protection status and scans",
        windows_ref: "wscui.cpl",
        status: Available,
        mapping: sib("crabby-security"),
        admin: false,
    },
    Applet {
        id: "windows-firewall",
        name: "Windows Defender Firewall",
        category: SystemAndSecurity,
        keywords: &[
            "firewall",
            "inbound rules",
            "outbound rules",
            "allow an app",
        ],
        description: "Firewall state and per-app allow/block rules",
        windows_ref: "firewall.cpl",
        status: Available,
        mapping: sib("crabby-firewall"),
        admin: true,
    },
    Applet {
        id: "windows-update",
        name: "Windows Update",
        category: SystemAndSecurity,
        keywords: &["update", "check for updates", "patch", "optional updates"],
        description: "Check for, download, and review system updates",
        windows_ref: "wuapp / Settings > Windows Update",
        status: ModelOnly,
        mapping: page("system-update", "updates"),
        admin: true,
    },
    Applet {
        id: "backup-and-restore",
        name: "Backup and Restore",
        category: SystemAndSecurity,
        keywords: &["backup", "restore", "system image", "file history"],
        description: "Back up files and restore from a backup",
        windows_ref: "sdclt.exe",
        status: Available,
        mapping: sib("crabby-backup"),
        admin: false,
    },
    Applet {
        id: "recovery",
        name: "Recovery",
        category: SystemAndSecurity,
        keywords: &[
            "reset this pc",
            "advanced startup",
            "system restore",
            "recovery drive",
        ],
        description: "Reset, restore points, and advanced startup options",
        windows_ref: "recovery (Control Panel)",
        status: Available,
        mapping: sib("crabby-recovery"),
        admin: true,
    },
    Applet {
        // Crabby-native (no classic Windows equivalent): the
        // distro installer prototype. Partial, not Available,
        // because it is dry-run only: it seals an install
        // manifest and refuses real disk writes until the
        // helper/QEMU/hardware gates pass.
        id: "install-crabby-linux",
        name: "Install Crabby Linux",
        category: SystemAndSecurity,
        keywords: &[
            "install",
            "distro",
            "installer",
            "partition",
            "dual boot",
            "manifest",
        ],
        description: "Install Crabby Linux (prototype, dry-run manifest only)",
        windows_ref: "none (Crabby native)",
        status: Partial,
        mapping: sib("crabby-installer"),
        admin: true,
    },
    Applet {
        id: "storage-spaces",
        name: "Storage Spaces",
        category: SystemAndSecurity,
        keywords: &["storage pool", "raid", "mirrored volume"],
        description: "Pooled storage volumes across disks",
        windows_ref: "Storage Spaces (Control Panel)",
        status: ModelOnly,
        mapping: page("storage_spaces", "pools"),
        admin: true,
    },
    Applet {
        id: "bitlocker",
        name: "BitLocker Drive Encryption",
        category: SystemAndSecurity,
        keywords: &[
            "encryption",
            "device encryption",
            "encrypt drive",
            "recovery key",
        ],
        description: "Full-disk encryption state and recovery keys",
        windows_ref: "BitLocker (Control Panel)",
        status: Partial,
        mapping: page("privacy-security", "device-encryption"),
        admin: true,
    },
    Applet {
        id: "administrative-tools",
        name: "Administrative Tools",
        category: SystemAndSecurity,
        keywords: &["admin tools", "windows tools", "mmc", "snap-ins"],
        description: "Collection of administration applets in this registry",
        windows_ref: "Administrative Tools folder",
        status: ModelOnly,
        mapping: Mapping::Collection { filter: "admin" },
        admin: true,
    },
    Applet {
        id: "event-viewer",
        name: "Event Viewer",
        category: SystemAndSecurity,
        keywords: &[
            "event log",
            "logs",
            "application log",
            "system log",
            "errors",
        ],
        description: "Browse application, security, and system event logs",
        windows_ref: "eventvwr.msc",
        status: Available,
        mapping: sib("crabby-eventviewer"),
        admin: false,
    },
    Applet {
        id: "services",
        name: "Services",
        category: SystemAndSecurity,
        keywords: &["daemon", "start service", "stop service", "startup type"],
        description: "Start, stop, and configure background services",
        windows_ref: "services.msc",
        status: Available,
        mapping: sib("crabby-services"),
        admin: true,
    },
    Applet {
        id: "task-scheduler",
        name: "Task Scheduler",
        category: SystemAndSecurity,
        keywords: &["scheduled tasks", "cron", "run at logon", "trigger"],
        description: "Schedule programs to run on a trigger",
        windows_ref: "taskschd.msc",
        status: ModelOnly,
        mapping: page("scheduler", "tasks"),
        admin: true,
    },
    Applet {
        id: "computer-management",
        name: "Computer Management",
        category: SystemAndSecurity,
        keywords: &[
            "compmgmt",
            "shared folders",
            "local users",
            "disk management",
        ],
        description: "Collection: devices, disks, events, services, users",
        windows_ref: "compmgmt.msc",
        status: ModelOnly,
        mapping: Mapping::Collection { filter: "admin" },
        admin: true,
    },
    Applet {
        id: "group-policy-editor",
        name: "Group Policy Editor",
        category: SystemAndSecurity,
        keywords: &["gpedit", "policy", "administrative templates"],
        description: "Local group policy settings",
        windows_ref: "gpedit.msc",
        status: ModelOnly,
        mapping: page("policy", "computer"),
        admin: true,
    },
    Applet {
        id: "registry-editor",
        name: "Registry Editor",
        category: SystemAndSecurity,
        keywords: &["regedit", "registry", "hkey"],
        description: "Edit the system registry",
        windows_ref: "regedit.exe",
        status: ModelOnly,
        mapping: page("config_editor", "tree"),
        admin: true,
    },
    Applet {
        id: "performance-monitor",
        name: "Performance Monitor",
        category: SystemAndSecurity,
        keywords: &["perfmon", "resource monitor", "cpu usage", "counters"],
        description: "Live CPU, memory, disk, and network performance",
        windows_ref: "perfmon.msc",
        status: Partial,
        mapping: sib("crabby-task-manager"),
        admin: false,
    },
    Applet {
        id: "system-configuration",
        name: "System Configuration",
        category: SystemAndSecurity,
        keywords: &["msconfig", "boot options", "selective startup", "safe boot"],
        description: "Boot options and selective startup",
        windows_ref: "msconfig.exe",
        status: Partial,
        mapping: page("apps", "startup"),
        admin: true,
    },
    Applet {
        id: "troubleshooting",
        name: "Troubleshooting",
        category: SystemAndSecurity,
        keywords: &["fix problems", "diagnostics", "troubleshooter"],
        description: "Guided fix-it diagnostics for common problems",
        windows_ref: "Troubleshooting (Control Panel)",
        status: ModelOnly,
        mapping: page("troubleshooting", "flows"),
        admin: false,
    },
    Applet {
        id: "disk-cleanup",
        name: "Disk Cleanup",
        category: SystemAndSecurity,
        keywords: &["free up space", "temporary files", "cleanmgr"],
        description: "Free disk space by removing temporary files",
        windows_ref: "cleanmgr.exe",
        status: ModelOnly,
        mapping: page("storage", "cleanup"),
        admin: false,
    },
    Applet {
        id: "optimize-drives",
        name: "Defragment and Optimize Drives",
        category: SystemAndSecurity,
        keywords: &["defrag", "trim", "optimize", "ssd"],
        description: "Optimize and trim drives",
        windows_ref: "dfrgui.exe",
        status: ModelOnly,
        mapping: page("storage", "optimize"),
        admin: true,
    },
    // ---------------------------------------- Network and Internet
    Applet {
        id: "network-and-sharing-center",
        name: "Network and Sharing Center",
        category: NetworkAndInternet,
        keywords: &[
            "network status",
            "sharing",
            "active networks",
            "troubleshoot network",
        ],
        description: "Network status, sharing, and connection overview",
        windows_ref: "ncpa.cpl (sharing center)",
        status: ModelOnly,
        mapping: page("network", "status"),
        admin: false,
    },
    Applet {
        id: "network-connections",
        name: "Network Connections",
        category: NetworkAndInternet,
        keywords: &[
            "adapter",
            "ethernet",
            "wi-fi adapter",
            "disable adapter",
            "ncpa",
        ],
        description: "Enable, disable, and configure network adapters",
        windows_ref: "ncpa.cpl",
        status: ModelOnly,
        mapping: page("network", "adapters"),
        admin: true,
    },
    Applet {
        id: "internet-options",
        name: "Internet Options",
        category: NetworkAndInternet,
        keywords: &["proxy", "browser settings", "inetcpl", "connections tab"],
        description: "Proxy and browser connection settings",
        windows_ref: "inetcpl.cpl",
        status: Partial,
        mapping: sib_args("crabby-browser", &["--settings"]),
        admin: false,
    },
    Applet {
        id: "remote-settings",
        name: "Remote Settings",
        category: NetworkAndInternet,
        keywords: &[
            "remote desktop",
            "remote assistance",
            "allow remote connections",
        ],
        description: "Remote Desktop and Remote Assistance access",
        windows_ref: "sysdm.cpl (Remote)",
        status: ModelOnly,
        mapping: page("remote", "desktop"),
        admin: true,
    },
    // ------------------------------------------ Hardware and Sound
    Applet {
        id: "device-manager",
        name: "Device Manager",
        category: HardwareAndSound,
        keywords: &["drivers", "hardware", "unknown device", "update driver"],
        description: "Hardware devices and their drivers",
        windows_ref: "devmgmt.msc",
        status: Available,
        mapping: sib("crabby-devmgr"),
        admin: true,
    },
    Applet {
        id: "disk-management",
        name: "Disk Management",
        category: HardwareAndSound,
        keywords: &["partitions", "format drive", "drive letter", "volumes"],
        description: "Partitions, volumes, and drive letters",
        windows_ref: "diskmgmt.msc",
        status: Available,
        mapping: sib("crabby-diskmgr"),
        admin: true,
    },
    Applet {
        id: "devices-and-printers",
        name: "Devices and Printers",
        category: HardwareAndSound,
        keywords: &["printer", "print queue", "bluetooth devices", "add device"],
        description: "Printers and connected devices",
        windows_ref: "Devices and Printers",
        status: ModelOnly,
        mapping: page("devices", "printers"),
        admin: false,
    },
    Applet {
        id: "bluetooth",
        name: "Bluetooth & Devices",
        category: HardwareAndSound,
        keywords: &["pair device", "bluetooth headphones", "wireless"],
        description: "Pair and manage Bluetooth devices",
        windows_ref: "Settings > Bluetooth & devices",
        status: ModelOnly,
        mapping: page("devices", "bluetooth"),
        admin: false,
    },
    Applet {
        id: "sound",
        name: "Sound",
        category: HardwareAndSound,
        keywords: &[
            "speakers",
            "microphone",
            "playback devices",
            "recording",
            "volume",
        ],
        description: "Playback and recording devices, volume, system sounds",
        windows_ref: "mmsys.cpl",
        status: Partial,
        mapping: page("sound", "output"),
        admin: false,
    },
    Applet {
        id: "power-options",
        name: "Power Options",
        category: HardwareAndSound,
        keywords: &[
            "sleep",
            "hibernate",
            "power plan",
            "screen timeout",
            "battery",
        ],
        description: "Power plans, sleep, and screen timeout",
        windows_ref: "powercfg.cpl",
        status: ModelOnly,
        mapping: page("power_plans", "plans"),
        admin: false,
    },
    Applet {
        id: "mouse",
        name: "Mouse",
        category: HardwareAndSound,
        keywords: &[
            "pointer speed",
            "double-click speed",
            "scroll lines",
            "buttons",
        ],
        description: "Pointer speed, buttons, wheel, and double-click",
        windows_ref: "main.cpl",
        status: ModelOnly,
        mapping: page("input", "mouse"),
        admin: false,
    },
    Applet {
        id: "keyboard",
        name: "Keyboard",
        category: HardwareAndSound,
        keywords: &["repeat delay", "repeat rate", "cursor blink"],
        description: "Key repeat delay/rate and cursor blink",
        windows_ref: "main.cpl (Keyboard)",
        status: ModelOnly,
        mapping: page("input", "keyboard"),
        admin: false,
    },
    Applet {
        id: "game-controllers",
        name: "Game Controllers",
        category: HardwareAndSound,
        keywords: &["joystick", "gamepad", "controller calibration"],
        description: "Gamepads and joysticks, gaming settings",
        windows_ref: "joy.cpl",
        status: ModelOnly,
        mapping: page("gaming", "controllers"),
        admin: false,
    },
    Applet {
        id: "autoplay",
        name: "AutoPlay",
        category: HardwareAndSound,
        keywords: &["removable drive", "insert disc", "default action"],
        description: "What happens when media or devices are inserted",
        windows_ref: "AutoPlay (Control Panel)",
        status: Partial,
        mapping: page("devices", "autoplay"),
        admin: false,
    },
    Applet {
        id: "color-management",
        name: "Color Management",
        category: HardwareAndSound,
        keywords: &["icc profile", "calibrate display", "color profile"],
        description: "Display and printer colour profiles",
        windows_ref: "colorcpl.exe",
        status: ModelOnly,
        mapping: page("color", "profiles"),
        admin: false,
    },
    Applet {
        id: "phone-and-modem",
        name: "Phone and Modem",
        category: HardwareAndSound,
        keywords: &["dialing rules", "modem", "area code"],
        description: "Dialing rules and modem settings",
        windows_ref: "telephon.cpl",
        status: ModelOnly,
        mapping: page("phone_modem", "locations"),
        admin: false,
    },
    Applet {
        id: "directx-diagnostic",
        name: "DirectX Diagnostic Tool",
        category: HardwareAndSound,
        keywords: &["dxdiag", "graphics diagnostics", "gpu info"],
        description: "Graphics and sound hardware diagnostics",
        windows_ref: "dxdiag.exe",
        status: ModelOnly,
        mapping: page("graphics_diag", "report"),
        admin: false,
    },
    // ------------------------------------------------------ Programs
    Applet {
        id: "programs-and-features",
        name: "Programs and Features",
        category: Programs,
        keywords: &["uninstall", "installed apps", "remove program", "appwiz"],
        description: "Uninstall or change installed programs",
        windows_ref: "appwiz.cpl",
        status: ModelOnly,
        mapping: page("apps", "installed"),
        admin: true,
    },
    Applet {
        id: "default-programs",
        name: "Default Programs",
        category: Programs,
        keywords: &[
            "default apps",
            "file associations",
            "open with",
            "protocol defaults",
        ],
        description: "Default app per file type, protocol, and MIME type",
        windows_ref: "Default Programs (Control Panel)",
        status: ModelOnly,
        mapping: page("apps", "defaults"),
        admin: false,
    },
    Applet {
        id: "turn-windows-features-on-off",
        name: "Turn Windows Features On or Off",
        category: Programs,
        keywords: &["optional features", "enable feature", "disable feature"],
        description: "Optional system features and components",
        windows_ref: "OptionalFeatures.exe",
        status: ModelOnly,
        mapping: page("apps", "optional-features"),
        admin: true,
    },
    Applet {
        id: "startup-apps",
        name: "Startup Apps",
        category: Programs,
        keywords: &["run at startup", "autostart", "boot apps"],
        description: "Apps that run automatically at sign-in",
        windows_ref: "Task Manager > Startup",
        status: ModelOnly,
        mapping: page("apps", "startup"),
        admin: false,
    },
    // -------------------------------------------------- User Accounts
    Applet {
        id: "user-accounts",
        name: "User Accounts",
        category: UserAccounts,
        keywords: &[
            "change password",
            "account type",
            "administrator",
            "add user",
        ],
        description: "Your account, other users, and account types",
        windows_ref: "netplwiz / User Accounts",
        status: ModelOnly,
        mapping: page("accounts", "users"),
        admin: true,
    },
    Applet {
        id: "credential-manager",
        name: "Credential Manager",
        category: UserAccounts,
        keywords: &[
            "saved passwords",
            "web credentials",
            "windows credentials",
            "vault",
        ],
        description: "Saved credential entries (metadata model; secrets never shown here)",
        windows_ref: "Credential Manager (Control Panel)",
        status: ModelOnly,
        mapping: page("accounts", "credentials"),
        admin: false,
    },
    Applet {
        id: "mail",
        name: "Mail",
        category: UserAccounts,
        keywords: &["mail profiles", "email account", "outlook profiles"],
        description: "Mail accounts and profiles",
        windows_ref: "mlcfg32.cpl",
        status: Partial,
        mapping: sib("crabby-mail"),
        admin: false,
    },
    Applet {
        id: "family-safety",
        name: "Family Safety",
        category: UserAccounts,
        keywords: &["parental controls", "child account", "screen time limits"],
        description: "Child accounts and parental controls",
        windows_ref: "Family Safety (Control Panel)",
        status: ModelOnly,
        mapping: page("family", "children"),
        admin: true,
    },
    // ------------------------------- Appearance and Personalization
    Applet {
        id: "personalization",
        name: "Personalization",
        category: AppearanceAndPersonalization,
        keywords: &["theme", "wallpaper", "accent colour", "lock screen"],
        description: "Theme, wallpaper, accent, and lock screen",
        windows_ref: "Personalization (Control Panel)",
        status: Partial,
        mapping: page("personalization", "theme"),
        admin: false,
    },
    Applet {
        id: "display",
        name: "Display",
        category: AppearanceAndPersonalization,
        keywords: &[
            "screen resolution",
            "scaling",
            "brightness",
            "night light",
            "multiple displays",
        ],
        description: "Resolution, scaling, brightness, and night light",
        windows_ref: "desk.cpl",
        status: ModelOnly,
        mapping: page("display", "resolution"),
        admin: false,
    },
    Applet {
        id: "taskbar-and-navigation",
        name: "Taskbar and Navigation",
        category: AppearanceAndPersonalization,
        keywords: &["taskbar", "start menu", "multitasking", "snap windows"],
        description: "Taskbar, Start, and window multitasking behaviour",
        windows_ref: "Taskbar and Navigation",
        status: ModelOnly,
        mapping: page("multitasking", "taskbar"),
        admin: false,
    },
    Applet {
        id: "fonts",
        name: "Fonts",
        category: AppearanceAndPersonalization,
        keywords: &["install font", "font preview", "typefaces"],
        description: "Installed fonts and font installation",
        windows_ref: "Fonts (Control Panel)",
        status: ModelOnly,
        mapping: page("fonts", "families"),
        admin: false,
    },
    Applet {
        id: "file-explorer-options",
        name: "File Explorer Options",
        category: AppearanceAndPersonalization,
        keywords: &[
            "folder options",
            "show hidden files",
            "file extensions",
            "single click",
        ],
        description: "Folder view, hidden files, and click behaviour",
        windows_ref: "Folder Options (Control Panel)",
        status: ModelOnly,
        mapping: page("explorer_options", "view"),
        admin: false,
    },
    Applet {
        id: "indexing-options",
        name: "Indexing Options",
        category: AppearanceAndPersonalization,
        keywords: &["search index", "indexed locations", "rebuild index"],
        description: "Search index locations and status",
        windows_ref: "Indexing Options (Control Panel)",
        status: ModelOnly,
        mapping: page("search", "indexing"),
        admin: false,
    },
    Applet {
        id: "notifications",
        name: "Notification Area Icons",
        category: AppearanceAndPersonalization,
        keywords: &["system tray", "notification icons", "do not disturb"],
        description: "Notification icons and alert behaviour",
        windows_ref: "Notification Area Icons",
        status: ModelOnly,
        mapping: page("notifications", "icons"),
        admin: false,
    },
    Applet {
        id: "privacy",
        name: "Privacy",
        category: AppearanceAndPersonalization,
        keywords: &[
            "location",
            "camera access",
            "microphone access",
            "app permissions",
        ],
        description: "Location, camera, microphone, and app permissions",
        windows_ref: "Settings > Privacy",
        status: ModelOnly,
        mapping: page("privacy-security", "permissions"),
        admin: false,
    },
    // ---------------------------------------------- Clock and Region
    Applet {
        id: "date-and-time",
        name: "Date and Time",
        category: ClockAndRegion,
        keywords: &["clock", "time zone", "set time automatically", "calendar"],
        description: "Date, time, time zone, and automatic sync",
        windows_ref: "timedate.cpl",
        status: ModelOnly,
        mapping: page("time-language", "date-time"),
        admin: true,
    },
    Applet {
        id: "region",
        name: "Region",
        category: ClockAndRegion,
        keywords: &[
            "locale",
            "number format",
            "currency format",
            "regional format",
        ],
        description: "Regional number, date, and currency formats",
        windows_ref: "intl.cpl",
        status: ModelOnly,
        mapping: page("time-language", "region"),
        admin: false,
    },
    Applet {
        id: "language",
        name: "Language",
        category: ClockAndRegion,
        keywords: &[
            "keyboard layout",
            "display language",
            "input language",
            "add language",
        ],
        description: "Display language and keyboard layouts",
        windows_ref: "Language (Control Panel)",
        status: ModelOnly,
        mapping: page("time-language", "language"),
        admin: false,
    },
    // ------------------------------------------------ Ease of Access
    Applet {
        id: "ease-of-access-center",
        name: "Ease of Access Center",
        category: EaseOfAccess,
        keywords: &[
            "accessibility",
            "magnifier",
            "narrator",
            "high contrast",
            "text size",
        ],
        description: "Magnifier, narrator, contrast, and text scaling",
        windows_ref: "Ease of Access Center",
        status: ModelOnly,
        mapping: page("accessibility", "overview"),
        admin: false,
    },
    Applet {
        id: "speech-recognition",
        name: "Speech Recognition",
        category: EaseOfAccess,
        keywords: &["voice control", "dictation", "microphone setup"],
        description: "Voice control and dictation setup",
        windows_ref: "Speech Recognition (Control Panel)",
        status: ModelOnly,
        mapping: page("speech", "profiles"),
        admin: false,
    },
    Applet {
        id: "character-map",
        name: "Character Map",
        category: EaseOfAccess,
        keywords: &["symbols", "special characters", "unicode", "charmap"],
        description: "Browse and copy special characters",
        windows_ref: "charmap.exe",
        status: ModelOnly,
        mapping: page("charmap", "browse"),
        admin: false,
    },
];

/// Sibling binaries a launch plan may name. Anything else —
/// shells included — is refused by [`validate_argv`].
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "crabby-backup",
    "crabby-browser",
    "crabby-clock",
    "crabby-devmgr",
    "crabby-diskmgr",
    "crabby-eventviewer",
    "crabby-files",
    "crabby-firewall",
    "crabby-installer",
    "crabby-mail",
    "crabby-recovery",
    "crabby-search",
    "crabby-security",
    "crabby-services",
    "crabby-shell",
    "crabby-store",
    "crabby-task-manager",
    "crabby-widgets",
    "crabbyfiles",
];

/// Settings page slugs a deep-link may name (one per
/// `settings_*.rs` model plus the shell's built-in categories).
pub const ALLOWED_PAGES: &[&str] = &[
    "accessibility",
    "advanced",
    "accounts",
    "apps",
    "charmap",
    "color",
    "config_editor",
    "control-panel",
    "devices",
    "explorer_options",
    "family",
    "display",
    "fonts",
    "gaming",
    "graphics_diag",
    "input",
    "multitasking",
    "network",
    "notifications",
    "personalization",
    "phone_modem",
    "policy",
    "power_plans",
    "privacy-security",
    "remote",
    "scheduler",
    "search",
    "sound",
    "speech",
    "storage",
    "storage_spaces",
    "system-update",
    "time-language",
    "troubleshooting",
];

// --------------------------------------------------------------- registry

pub fn applet(id: &str) -> Option<&'static Applet> {
    APPLETS.iter().find(|a| a.id == id)
}

pub fn applets_in(category: Category) -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().filter(|a| a.category == category).collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

pub fn admin_applets() -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().filter(|a| a.admin).collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

/// Catalogue self-check: unique ids/names, non-empty fields,
/// allowlisted targets, status/mapping agreement. Empty = valid.
/// Run in tests and (cheaply) at shell startup in debug builds.
pub fn validate_catalogue() -> Vec<String> {
    let mut errs = Vec::new();
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for a in APPLETS {
        if !ids.insert(a.id) {
            errs.push(format!("duplicate applet id {}", a.id));
        }
        if !names.insert(a.name) {
            errs.push(format!("duplicate applet name {}", a.name));
        }
        if !is_slug(a.id) {
            errs.push(format!("applet id {} is not a slug", a.id));
        }
        if a.name.trim().is_empty() || a.description.trim().is_empty() {
            errs.push(format!("applet {} has empty name/description", a.id));
        }
        if a.keywords.is_empty() || a.keywords.iter().any(|k| k.trim().is_empty()) {
            errs.push(format!("applet {} has empty keywords", a.id));
        }
        match (&a.mapping, a.status) {
            (Mapping::NotImplemented { reason }, Status::NotImplemented) => {
                if reason.trim().is_empty() {
                    errs.push(format!("applet {} gap has no reason", a.id));
                }
            }
            (Mapping::NotImplemented { .. }, s) => {
                errs.push(format!("applet {} unmapped but status {s:?}", a.id));
            }
            (_, Status::NotImplemented) => {
                errs.push(format!("applet {} mapped but status NotImplemented", a.id));
            }
            (Mapping::Sibling { program, args }, _) => {
                if let Err(e) = validate_argv(program, args) {
                    errs.push(format!("applet {}: {e}", a.id));
                }
            }
            (Mapping::Settings { page, anchor }, _) => {
                if !ALLOWED_PAGES.contains(page) || !is_slug(anchor) {
                    errs.push(format!(
                        "applet {} bad settings target {page}#{anchor}",
                        a.id
                    ));
                }
            }
            (Mapping::Collection { filter }, _) => {
                if *filter != "admin" {
                    errs.push(format!("applet {} unknown collection {filter}", a.id));
                }
            }
        }
    }
    for cat in Category::ALL {
        if applets_in(cat).is_empty() {
            errs.push(format!("category {} has no applets", cat.label()));
        }
    }
    errs
}

pub fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

// ---------------------------------------------------------------- coverage

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub total: usize,
    pub available: usize,
    pub partial: usize,
    pub model_only: usize,
    pub not_implemented: usize,
}

impl Coverage {
    pub fn mapped(&self) -> usize {
        self.total - self.not_implemented
    }
    /// Mapped share in tenths of a percent (integer math; the UI
    /// formats `mapped_pct_tenths() / 10` with one decimal).
    pub fn mapped_pct_tenths(&self) -> u32 {
        if self.total == 0 {
            return 0;
        }
        (self.mapped() as u32 * 1000) / self.total as u32
    }
    pub fn available_pct_tenths(&self) -> u32 {
        if self.total == 0 {
            return 0;
        }
        (self.available as u32 * 1000) / self.total as u32
    }
}

pub fn coverage() -> Coverage {
    let mut c = Coverage {
        total: APPLETS.len(),
        ..Coverage::default()
    };
    for a in APPLETS {
        match a.status {
            Status::Available => c.available += 1,
            Status::Partial => c.partial += 1,
            Status::ModelOnly => c.model_only += 1,
            Status::NotImplemented => c.not_implemented += 1,
        }
    }
    c
}

pub fn coverage_in(category: Category) -> Coverage {
    let mut c = Coverage::default();
    for a in APPLETS.iter().filter(|a| a.category == category) {
        c.total += 1;
        match a.status {
            Status::Available => c.available += 1,
            Status::Partial => c.partial += 1,
            Status::ModelOnly => c.model_only += 1,
            Status::NotImplemented => c.not_implemented += 1,
        }
    }
    c
}

// ------------------------------------------------------------------- views

/// Classic "View by" modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    Category,
    LargeIcons,
    SmallIcons,
}

impl ViewMode {
    pub const ALL: [ViewMode; 3] = [
        ViewMode::Category,
        ViewMode::LargeIcons,
        ViewMode::SmallIcons,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ViewMode::Category => "Category",
            ViewMode::LargeIcons => "Large icons",
            ViewMode::SmallIcons => "Small icons",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            ViewMode::Category => "category",
            ViewMode::LargeIcons => "large-icons",
            ViewMode::SmallIcons => "small-icons",
        }
    }

    pub fn from_slug(slug: &str) -> Option<ViewMode> {
        ViewMode::ALL.into_iter().find(|v| v.slug() == slug)
    }
}

/// Geometry the renderer needs for a view at a given content
/// width. Pure arithmetic so screenshot QA can pin it exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutSpec {
    pub view: ViewMode,
    pub icon_px: u32,
    pub cell_w_px: u32,
    pub cell_h_px: u32,
    pub columns: u32,
    /// Category view groups under headings; icon views are flat.
    pub grouped: bool,
    /// Category view shows the top task links per category.
    pub show_task_links: bool,
}

pub fn layout_for(view: ViewMode, content_width_px: u32) -> LayoutSpec {
    let (icon_px, cell_w_px, cell_h_px, grouped, show_task_links) = match view {
        ViewMode::Category => (32, 360, 72, true, true),
        ViewMode::LargeIcons => (48, 112, 96, false, false),
        ViewMode::SmallIcons => (16, 220, 28, false, false),
    };
    let columns = (content_width_px / cell_w_px).max(1);
    LayoutSpec {
        view,
        icon_px,
        cell_w_px,
        cell_h_px,
        columns,
        grouped,
        show_task_links,
    }
}

/// One category block in Category view: heading, up to three
/// "task" links (the first applets alphabetically that are
/// mapped), then every applet in the category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CategoryBlock {
    pub category: Category,
    pub task_links: Vec<&'static Applet>,
    pub applets: Vec<&'static Applet>,
}

pub fn category_view() -> Vec<CategoryBlock> {
    Category::ALL
        .into_iter()
        .map(|category| {
            let applets = applets_in(category);
            let task_links = applets
                .iter()
                .filter(|a| a.status.is_mapped())
                .take(3)
                .copied()
                .collect();
            CategoryBlock {
                category,
                task_links,
                applets,
            }
        })
        .filter(|b| !b.applets.is_empty())
        .collect()
}

/// Flat alphabetical list for Large/Small icons views.
pub fn icon_view() -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

// ------------------------------------------------------------------ search

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub applet: &'static Applet,
    pub score: u32,
}

fn normalize(s: &str) -> String {
    s.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut it = haystack.chars();
    needle.chars().all(|n| it.by_ref().any(|h| h == n))
}

/// Score one applet against a normalized query. Deterministic,
/// explainable weights; 0 = no hit. Exact/prefix name matches
/// dominate so "sound" finds Sound before "system sounds" text.
pub fn score_applet(applet: &Applet, raw_query: &str) -> u32 {
    let q = normalize(raw_query);
    if q.is_empty() {
        return 0;
    }
    let name = normalize(applet.name);
    let mut score = 0u32;
    if name == q {
        score += 1000;
    } else if name.starts_with(&q) {
        score += 600;
    } else if name.split_whitespace().any(|w| w.starts_with(&q)) {
        score += 450;
    } else if name.contains(&q) {
        score += 350;
    }
    if normalize(applet.windows_ref) == q {
        score += 500;
    } else if normalize(applet.windows_ref).contains(&q) {
        score += 200;
    }
    if normalize(applet.id) == q {
        score += 500;
    }
    for kw in applet.keywords {
        let kw = normalize(kw);
        if kw == q {
            score += 400;
        } else if kw.starts_with(&q) {
            score += 250;
        } else if kw.contains(&q) {
            score += 150;
        }
    }
    if normalize(applet.category.label()).contains(&q) {
        score += 60;
    }
    if normalize(applet.description).contains(&q) {
        score += 80;
    }
    // Multi-token fallback: every query token appears somewhere.
    let tokens: Vec<&str> = q.split_whitespace().collect();
    if tokens.len() > 1 {
        let hay = format!(
            "{} {} {} {}",
            name,
            applet.keywords.join(" ").to_ascii_lowercase(),
            applet.description.to_ascii_lowercase(),
            applet.category.label().to_ascii_lowercase()
        );
        if tokens.iter().all(|t| hay.contains(t)) {
            score += 120;
        }
    }
    // Last resort: fuzzy subsequence on the name ("dvcmgr").
    if score == 0 && q.len() >= 3 && is_subsequence(&q.replace(' ', ""), &name.replace(' ', "")) {
        score += 40;
    }
    score
}

/// Ranked search. Empty query returns the flat icon-view order
/// with score 0 (the "show everything" state). Ties break by
/// name, then id — never by declaration order — so results are
/// stable across catalogue edits.
pub fn search(raw_query: &str, limit: usize) -> Vec<SearchHit> {
    if normalize(raw_query).is_empty() {
        return icon_view()
            .into_iter()
            .take(limit)
            .map(|applet| SearchHit { applet, score: 0 })
            .collect();
    }
    let mut hits: Vec<SearchHit> = APPLETS
        .iter()
        .map(|applet| SearchHit {
            applet,
            score: score_applet(applet, raw_query),
        })
        .filter(|h| h.score > 0)
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.applet.name.cmp(b.applet.name))
            .then(a.applet.id.cmp(b.applet.id))
    });
    hits.truncate(limit);
    hits
}

// -------------------------------------------------------------- launch plan

/// A shell-free launch plan. The integrator executes
/// `program` with `args` via `Command::new(program).args(args)`
/// (never through a shell), or navigates to `deep_link`.
/// This module provides no way to run it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    pub applet_id: &'static str,
    pub kind: LaunchKind,
    /// Admin applet: integrator must show its elevation /
    /// confirmation UI before acting on the plan.
    pub requires_confirmation: bool,
    pub status: Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchKind {
    SiblingBinary {
        program: String,
        args: Vec<String>,
    },
    SettingsDeepLink {
        uri: String,
        page: &'static str,
        anchor: &'static str,
    },
    Collection {
        filter: &'static str,
    },
}

impl LaunchPlan {
    /// Human-readable one-liner for confirmation dialogs / audit.
    pub fn describe(&self) -> String {
        match &self.kind {
            LaunchKind::SiblingBinary { program, args } => {
                if args.is_empty() {
                    program.clone()
                } else {
                    format!("{program} {}", args.join(" "))
                }
            }
            LaunchKind::SettingsDeepLink { uri, .. } => uri.clone(),
            LaunchKind::Collection { filter } => {
                format!("control-panel collection:{filter}")
            }
        }
    }
}

/// Programs that must never appear in a plan, named explicitly so
/// refusal messages (and tests) are unambiguous.
pub const SHELL_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "rundll32",
    "rundll32.exe",
    "control",
    "control.exe",
    "explorer",
    "explorer.exe",
    "xdg-open",
    "open",
    "env",
    "sudo",
    "pkexec",
    "doas",
];

/// Validate a program + argv pair against the allowlist and the
/// shell-payload rules. Applied to every registry entry by
/// [`validate_catalogue`] and again inside [`plan_launch`], so a
/// future catalogue edit cannot smuggle a shell past the tests.
pub fn validate_argv(program: &str, args: &[&str]) -> AppletsResult<()> {
    let refuse = |why: String| Err(AppletsError::UnsafeLaunch(why));
    let base = program.rsplit('/').next().unwrap_or(program);
    if program.contains('/') || program.contains('\\') {
        return refuse(format!(
            "program must be a bare sibling name, not a path: {program:?}"
        ));
    }
    if SHELL_PROGRAMS.contains(&base.to_ascii_lowercase().as_str()) {
        return refuse(format!("shell/launcher program refused: {program}"));
    }
    if !ALLOWED_PROGRAMS.contains(&program) {
        return refuse(format!("program not in sibling allowlist: {program}"));
    }
    if args.len() > 4 {
        return refuse(format!("too many arguments ({})", args.len()));
    }
    for arg in args {
        if arg.is_empty() || arg.len() > 64 {
            return refuse(format!("argument empty or too long: {arg:?}"));
        }
        // Shell metacharacters, quoting, expansion, redirection,
        // chaining, newlines, URLs, and path traversal: all refused.
        if arg.chars().any(|c| {
            matches!(
                c,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '>'
                    | '<'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | '\\'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '*'
                    | '?'
                    | '~'
                    | '#'
                    | '!'
                    | ' '
                    | '\t'
            )
        }) {
            return refuse(format!("shell metacharacter in argument: {arg:?}"));
        }
        if arg.contains("..") || arg.contains("://") || arg.starts_with('/') {
            return refuse(format!("path/URL argument refused: {arg:?}"));
        }
        // Flags only from a tiny registry vocabulary.
        if arg.starts_with('-') && !matches!(*arg, "--settings" | "--about") {
            return refuse(format!("flag not in registry vocabulary: {arg}"));
        }
        if !arg.starts_with('-') && !is_slug(arg) {
            return refuse(format!("argument is not a plain slug: {arg:?}"));
        }
    }
    Ok(())
}

/// Build the launch plan for an applet. `extra` is whatever a
/// caller (UI, agent, deep-link handler) tried to append; any
/// non-empty extra is refused outright — plans are authored by
/// the registry alone, so there is no injection surface to audit.
pub fn plan_launch(applet_id: &str, extra: &[&str]) -> AppletsResult<LaunchPlan> {
    let a = applet(applet_id).ok_or_else(|| AppletsError::UnknownApplet(applet_id.to_string()))?;
    if !extra.is_empty() {
        return Err(AppletsError::UnsafeLaunch(format!(
            "caller-supplied arguments refused: {extra:?}"
        )));
    }
    let kind = match a.mapping {
        Mapping::Sibling { program, args } => {
            validate_argv(program, args)?;
            LaunchKind::SiblingBinary {
                program: program.to_string(),
                args: args.iter().map(|s| s.to_string()).collect(),
            }
        }
        Mapping::Settings { page, anchor } => {
            if !ALLOWED_PAGES.contains(&page) || !is_slug(anchor) {
                return Err(AppletsError::UnsafeLaunch(format!(
                    "settings target not allowlisted: {page}#{anchor}"
                )));
            }
            LaunchKind::SettingsDeepLink {
                uri: format!("crabby://settings/{page}#{anchor}"),
                page,
                anchor,
            }
        }
        Mapping::Collection { filter } => LaunchKind::Collection { filter },
        Mapping::NotImplemented { reason } => {
            return Err(AppletsError::NotImplemented {
                applet: a.name.to_string(),
                reason: reason.to_string(),
            });
        }
    };
    Ok(LaunchPlan {
        applet_id: a.id,
        kind,
        requires_confirmation: a.admin || a.id == "credential-manager",
        status: a.status,
    })
}

// --------------------------------------------------------- favourites/recent

pub const MAX_RECENT: usize = 12;
pub const MAX_FAVOURITES: usize = 24;

/// Per-user registry state. Persisted by the integrator as the
/// line format below (same hand-editable, corrupt-tolerant
/// contract as the other settings modules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserState {
    pub view: ViewMode,
    pub favourites: BTreeSet<String>,
    /// Most-recent first, de-duplicated, capped at [`MAX_RECENT`].
    pub recent: VecDeque<String>,
    pub launch_counts: BTreeMap<String, u32>,
}

impl Default for UserState {
    fn default() -> Self {
        Self {
            view: ViewMode::Category,
            favourites: BTreeSet::new(),
            recent: VecDeque::new(),
            launch_counts: BTreeMap::new(),
        }
    }
}

impl UserState {
    /// Toggle a favourite; returns the new state. Unknown ids and
    /// overflow past [`MAX_FAVOURITES`] are errors, not no-ops,
    /// so the UI can explain itself.
    pub fn toggle_favourite(&mut self, applet_id: &str) -> AppletsResult<bool> {
        if applet(applet_id).is_none() {
            return Err(AppletsError::UnknownApplet(applet_id.to_string()));
        }
        if self.favourites.remove(applet_id) {
            Ok(false)
        } else {
            if self.favourites.len() >= MAX_FAVOURITES {
                return Err(AppletsError::InvalidState(format!(
                    "favourites capped at {MAX_FAVOURITES}"
                )));
            }
            self.favourites.insert(applet_id.to_string());
            Ok(true)
        }
    }

    /// Record an activation the integrator actually performed
    /// (call after executing a plan, not when merely planning).
    pub fn record_launch(&mut self, applet_id: &str) -> AppletsResult<()> {
        if applet(applet_id).is_none() {
            return Err(AppletsError::UnknownApplet(applet_id.to_string()));
        }
        self.recent.retain(|id| id != applet_id);
        self.recent.push_front(applet_id.to_string());
        self.recent.truncate(MAX_RECENT);
        *self.launch_counts.entry(applet_id.to_string()).or_insert(0) += 1;
        Ok(())
    }

    pub fn favourite_applets(&self) -> Vec<&'static Applet> {
        self.favourites.iter().filter_map(|id| applet(id)).collect()
    }

    pub fn recent_applets(&self) -> Vec<&'static Applet> {
        self.recent.iter().filter_map(|id| applet(id)).collect()
    }

    /// Most-launched first (ties by name), for a "frequent" row.
    pub fn frequent_applets(&self, limit: usize) -> Vec<&'static Applet> {
        let mut rows: Vec<(&Applet, u32)> = self
            .launch_counts
            .iter()
            .filter_map(|(id, n)| applet(id).map(|a| (a, *n)))
            .collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.name.cmp(b.0.name)));
        rows.into_iter().take(limit).map(|(a, _)| a).collect()
    }

    /// Drop ids the catalogue no longer knows (renamed/removed
    /// applets in an older saved file). Returns how many dropped.
    pub fn prune_unknown(&mut self) -> usize {
        let before = self.favourites.len() + self.recent.len() + self.launch_counts.len();
        self.favourites.retain(|id| applet(id).is_some());
        self.recent.retain(|id| applet(id).is_some());
        self.launch_counts.retain(|id, _| applet(id).is_some());
        before - (self.favourites.len() + self.recent.len() + self.launch_counts.len())
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby control panel state v1\n");
        out.push_str(&format!("view={}\n", self.view.slug()));
        for id in &self.favourites {
            out.push_str(&format!("favourite={id}\n"));
        }
        for id in &self.recent {
            out.push_str(&format!("recent={id}\n"));
        }
        for (id, n) in &self.launch_counts {
            out.push_str(&format!("count={id}:{n}\n"));
        }
        out
    }

    /// Corrupt-tolerant: unknown keys/lines are skipped, unknown
    /// applet ids pruned, caps re-applied. Never fails on shape;
    /// only a wholly non-text input is the caller's problem.
    pub fn deserialize(text: &str) -> UserState {
        let mut st = UserState::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "view" => {
                    if let Some(v) = ViewMode::from_slug(value.trim()) {
                        st.view = v;
                    }
                }
                // Unknown ids are dropped at insert time, not
                // after the caps fill: otherwise a run of unknown
                // ids crowds out later known favourites/recents.
                "favourite" => {
                    let id = value.trim();
                    if applet(id).is_some() && st.favourites.len() < MAX_FAVOURITES {
                        st.favourites.insert(id.to_string());
                    }
                }
                "recent" => {
                    let id = value.trim().to_string();
                    if applet(&id).is_some()
                        && !st.recent.contains(&id)
                        && st.recent.len() < MAX_RECENT
                    {
                        st.recent.push_back(id);
                    }
                }
                "count" => {
                    if let Some((id, n)) = value.trim().rsplit_once(':') {
                        if let Ok(n) = n.parse::<u32>() {
                            st.launch_counts.insert(id.to_string(), n);
                        }
                    }
                }
                _ => {}
            }
        }
        st.prune_unknown();
        st
    }
}

// ------------------------------------------------- credential manager model

/// Credential Manager, metadata only. This model deliberately
/// has no field that could hold a secret: entries describe that
/// a credential exists, where it applies, and when it changed.
/// The secret itself belongs to the platform keyring layer and
/// is never read, returned, logged, or agent-visible here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CredentialKind {
    Web,
    Windows,
    Generic,
    Certificate,
}

impl CredentialKind {
    pub fn label(self) -> &'static str {
        match self {
            CredentialKind::Web => "Web credential",
            CredentialKind::Windows => "Windows credential",
            CredentialKind::Generic => "Generic credential",
            CredentialKind::Certificate => "Certificate-based credential",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialMeta {
    pub id: String,
    pub kind: CredentialKind,
    /// Target the credential applies to: a host or service name.
    /// URLs with embedded credentials are rejected on insert.
    pub target: String,
    /// Display hint only (e.g. an account name the user chose to
    /// label the entry with). Rendered redacted by default.
    pub username_hint: String,
    pub created_unix: u64,
    pub modified_unix: u64,
    /// Whether the keyring layer holds a secret for this entry.
    pub has_secret: bool,
}

impl CredentialMeta {
    /// `alice@example.com` -> `a***@example.com`; short hints
    /// collapse to `***`. Safe for screenshots and audit logs.
    pub fn redacted_username(&self) -> String {
        let hint = self.username_hint.trim();
        if hint.is_empty() {
            return "(no username hint)".to_string();
        }
        // First *char*, never first byte: `&hint[..1]` panics
        // on a multi-byte first character.
        let first = hint.chars().next().unwrap_or('*');
        match hint.split_once('@') {
            Some((local, domain)) if local.chars().count() > 1 => {
                format!("{first}***@{domain}")
            }
            _ if hint.chars().count() > 2 => format!("{first}***"),
            _ => "***".to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialVaultMeta {
    entries: BTreeMap<String, CredentialMeta>,
}

impl CredentialVaultMeta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, meta: CredentialMeta) -> AppletsResult<()> {
        if !is_slug(&meta.id) {
            return Err(AppletsError::InvalidCredentialMeta(format!(
                "id must be a slug: {:?}",
                meta.id
            )));
        }
        let target = meta.target.trim();
        if target.is_empty() || target.len() > 253 {
            return Err(AppletsError::InvalidCredentialMeta(
                "target must be a non-empty host/service name".into(),
            ));
        }
        // A target must never smuggle a secret: no URL userinfo,
        // no query strings, no whitespace/control characters.
        if target.contains('@') && target.contains("://")
            || target.contains('?')
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(AppletsError::InvalidCredentialMeta(format!(
                "target looks like it embeds credentials or a query: {target:?}"
            )));
        }
        if meta.modified_unix < meta.created_unix {
            return Err(AppletsError::InvalidCredentialMeta(
                "modified before created".into(),
            ));
        }
        if self.entries.contains_key(&meta.id) {
            return Err(AppletsError::DuplicateCredential(meta.id.clone()));
        }
        self.entries.insert(meta.id.clone(), meta);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> AppletsResult<CredentialMeta> {
        self.entries
            .remove(id)
            .ok_or_else(|| AppletsError::CredentialNotFound(id.to_string()))
    }

    pub fn get(&self, id: &str) -> Option<&CredentialMeta> {
        self.entries.get(id)
    }

    /// Entries sorted by target, then id — the classic list order.
    pub fn list(&self) -> Vec<&CredentialMeta> {
        let mut out: Vec<&CredentialMeta> = self.entries.values().collect();
        out.sort_by(|a, b| a.target.cmp(&b.target).then(a.id.cmp(&b.id)));
        out
    }

    pub fn list_kind(&self, kind: CredentialKind) -> Vec<&CredentialMeta> {
        self.list().into_iter().filter(|e| e.kind == kind).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ------------------------------------------------------ agent policy/audit

/// Actions an autonomous agent may request against the registry.
/// Note what is absent: there is no execute/open action (agents
/// get launch *plans*; a human confirms execution) and no
/// reveal-credential action at all — it is unrepresentable, not
/// merely denied, so no policy edit can enable it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ListApplets,
    SearchApplets,
    GetLaunchPlan,
    ReadCredentialMeta,
    ToggleFavourite,
}

impl AgentAction {
    pub const ALL: [AgentAction; 5] = [
        AgentAction::ListApplets,
        AgentAction::SearchApplets,
        AgentAction::GetLaunchPlan,
        AgentAction::ReadCredentialMeta,
        AgentAction::ToggleFavourite,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ListApplets => "list control panel applets",
            AgentAction::SearchApplets => "search control panel applets",
            AgentAction::GetLaunchPlan => "get applet launch plan",
            AgentAction::ReadCredentialMeta => "read credential metadata",
            AgentAction::ToggleFavourite => "toggle applet favourite",
        }
    }

    pub fn is_read_only(self) -> bool {
        !matches!(self, AgentAction::ToggleFavourite)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRule {
    Allow,
    Deny,
    RequireConfirmation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Allowed,
    Denied,
    NeedsConfirmation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditConfig {
    pub enabled: bool,
    /// Absolute path or `~/...`; `..` segments are rejected.
    pub log_path: String,
    pub retention_days: u32,
    pub max_bytes: u64,
    /// Search queries can contain anything the user typed; the
    /// audit line stores only their length unless this is on.
    pub include_queries: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: "~/.local/share/crabby/agent-audit.log".to_string(),
            retention_days: 90,
            max_bytes: 10 * 1024 * 1024,
            include_queries: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Deny-by-default: the default policy is disabled *and* has no
/// rules, so enabling the agent alone grants nothing; each
/// action needs an explicit rule. (Stricter than the read-allow
/// defaults in some sibling modules, per this module's spec.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub rules: BTreeMap<AgentAction, AgentRule>,
    pub audit: AuditConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: BTreeMap::new(),
            audit: AuditConfig::default(),
        }
    }
}

impl AgentPolicy {
    pub fn rule(&self, action: AgentAction) -> AgentRule {
        self.rules.get(&action).copied().unwrap_or(AgentRule::Deny)
    }

    pub fn decide(&self, action: AgentAction, user_confirmed: bool) -> AgentDecision {
        if !self.enabled {
            return AgentDecision::Denied;
        }
        match self.rule(action) {
            AgentRule::Allow => AgentDecision::Allowed,
            AgentRule::Deny => AgentDecision::Denied,
            AgentRule::RequireConfirmation => {
                if user_confirmed {
                    AgentDecision::Allowed
                } else {
                    AgentDecision::NeedsConfirmation
                }
            }
        }
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();
        let audit = &self.audit;
        if self.enabled && !audit.enabled {
            report.errors.push(
                "agent is enabled but audit logging is off; agent actions must be auditable".into(),
            );
        }
        if !self.enabled && self.rules.values().any(|r| *r == AgentRule::Allow) {
            report
                .warnings
                .push("agent is disabled; Allow rules are inert until it is enabled".into());
        }
        if self.rule(AgentAction::ToggleFavourite) == AgentRule::Allow {
            report.warnings.push(
                "agent may toggle favourites without asking first (writes user state)".into(),
            );
        }
        if audit.enabled {
            let path = audit.log_path.trim();
            if path.is_empty() {
                report
                    .errors
                    .push("audit log path must not be empty".into());
            } else if !(path.starts_with('/') || path.starts_with("~/")) {
                report
                    .errors
                    .push("audit log path must be absolute or start with ~/".into());
            } else if path.split('/').any(|seg| seg == "..") {
                report
                    .errors
                    .push("audit log path must not contain .. segments".into());
            } else if path.ends_with('/') {
                report
                    .errors
                    .push("audit log path must name a file, not a directory".into());
            }
            if audit.retention_days == 0 || audit.retention_days > 3650 {
                report
                    .errors
                    .push("audit retention must be between 1 and 3650 days".into());
            }
            if audit.max_bytes < 64 * 1024 {
                report
                    .errors
                    .push("audit log size cap must be at least 64 KiB".into());
            } else if audit.max_bytes > 1024 * 1024 * 1024 {
                report
                    .errors
                    .push("audit log size cap must be at most 1 GiB".into());
            }
            if audit.include_queries {
                report.warnings.push(
                    "audit log will contain raw search queries; keep off unless debugging".into(),
                );
            }
        }
        report
    }
}

/// One audited agent attempt — allowed, denied, or awaiting
/// confirmation. The gate appends one for *every* call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub unix_time: u64,
    pub action: AgentAction,
    pub decision: AgentDecision,
    /// Applet id / result count / query length — never a secret,
    /// never a raw query unless `include_queries` is on.
    pub detail: String,
}

impl AuditEntry {
    pub fn to_line(&self) -> String {
        format!(
            "{} agent {:?} {} {}",
            self.unix_time,
            self.decision,
            self.action.label(),
            self.detail.replace('\n', " ")
        )
    }
}

/// The only agent-facing surface. Holds the policy and the
/// in-memory audit trail the integrator persists. Methods never
/// execute a launch plan and never return credential secrets
/// (the model has none to return).
#[derive(Clone, Debug, Default)]
pub struct AgentGate {
    pub policy: AgentPolicy,
    pub audit_log: Vec<AuditEntry>,
}

impl AgentGate {
    pub fn new(policy: AgentPolicy) -> AppletsResult<Self> {
        let report = policy.validate();
        if report.is_valid() {
            Ok(Self {
                policy,
                audit_log: Vec::new(),
            })
        } else {
            Err(AppletsError::InvalidAgentConfig(report.errors))
        }
    }

    fn gate(
        &mut self,
        action: AgentAction,
        user_confirmed: bool,
        unix_time: u64,
        detail: String,
    ) -> AppletsResult<()> {
        let decision = self.policy.decide(action, user_confirmed);
        if self.policy.audit.enabled {
            self.audit_log.push(AuditEntry {
                unix_time,
                action,
                decision,
                detail,
            });
        }
        match decision {
            AgentDecision::Allowed => Ok(()),
            _ => Err(AppletsError::AgentDenied { action, decision }),
        }
    }

    pub fn list(
        &mut self,
        category: Option<Category>,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<&'static Applet>> {
        let detail = category
            .map(|c| c.slug().to_string())
            .unwrap_or_else(|| "all".into());
        self.gate(AgentAction::ListApplets, user_confirmed, unix_time, detail)?;
        Ok(match category {
            Some(c) => applets_in(c),
            None => icon_view(),
        })
    }

    pub fn search(
        &mut self,
        query: &str,
        limit: usize,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<SearchHit>> {
        let detail = if self.policy.audit.include_queries {
            format!("query={query:?}")
        } else {
            format!("query_len={}", query.chars().count())
        };
        self.gate(
            AgentAction::SearchApplets,
            user_confirmed,
            unix_time,
            detail,
        )?;
        Ok(search(query, limit.min(64)))
    }

    /// Returns a plan for a human/integrator to confirm and run;
    /// the gate itself executes nothing.
    pub fn launch_plan(
        &mut self,
        applet_id: &str,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<LaunchPlan> {
        self.gate(
            AgentAction::GetLaunchPlan,
            user_confirmed,
            unix_time,
            format!("applet={applet_id}"),
        )?;
        plan_launch(applet_id, &[])
    }

    pub fn credential_meta(
        &mut self,
        vault: &CredentialVaultMeta,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<(String, CredentialKind, String)>> {
        self.gate(
            AgentAction::ReadCredentialMeta,
            user_confirmed,
            unix_time,
            format!("entries={}", vault.len()),
        )?;
        // Target + kind + redacted username only.
        Ok(vault
            .list()
            .into_iter()
            .map(|e| (e.target.clone(), e.kind, e.redacted_username()))
            .collect())
    }

    pub fn toggle_favourite(
        &mut self,
        state: &mut UserState,
        applet_id: &str,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<bool> {
        self.gate(
            AgentAction::ToggleFavourite,
            user_confirmed,
            unix_time,
            format!("applet={applet_id}"),
        )?;
        state.toggle_favourite(applet_id)
    }
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_is_complete_and_valid() {
        assert_eq!(validate_catalogue(), Vec::<String>::new());
        // The applets named in the spec must all be present.
        for id in [
            "programs-and-features",
            "device-manager",
            "disk-management",
            "event-viewer",
            "services",
            "windows-firewall",
            "network-connections",
            "power-options",
            "sound",
            "mouse",
            "keyboard",
            "fonts",
            "region",
            "date-and-time",
            "user-accounts",
            "credential-manager",
            "backup-and-restore",
            "recovery",
            "system",
            "administrative-tools",
        ] {
            assert!(applet(id).is_some(), "missing applet {id}");
        }
        assert!(
            APPLETS.len() >= 50,
            "catalogue too small: {}",
            APPLETS.len()
        );
        for cat in Category::ALL {
            assert!(
                !applets_in(cat).is_empty(),
                "empty category {}",
                cat.label()
            );
        }
    }

    #[test]
    fn mapping_coverage_is_honest_and_counted() {
        let c = coverage();
        assert_eq!(c.total, APPLETS.len());
        assert_eq!(
            c.available + c.partial + c.model_only + c.not_implemented,
            c.total
        );
        assert_eq!(c.mapped() + c.not_implemented, c.total);
        // Every mapped applet produces a plan; every gap refuses
        // with a reason. No silent dead ends in either direction.
        for a in APPLETS {
            match plan_launch(a.id, &[]) {
                Ok(plan) => {
                    assert!(a.status.is_mapped(), "{} planned but unmapped", a.id);
                    assert_eq!(plan.applet_id, a.id);
                }
                Err(AppletsError::NotImplemented { reason, .. }) => {
                    assert_eq!(a.status, Status::NotImplemented);
                    assert!(!reason.trim().is_empty());
                }
                Err(e) => panic!("{}: unexpected plan error {e}", a.id),
            }
        }
        // Coverage floor: most classic applets map somewhere, and
        // the gaps are the documented minority, not the norm.
        assert!(
            c.mapped_pct_tenths() >= 700,
            "mapped only {}%",
            c.mapped_pct_tenths() / 10
        );
        assert!(c.available >= 8, "expected sibling-binary applets");
        let per_cat: usize = Category::ALL
            .iter()
            .map(|cat| coverage_in(*cat).total)
            .sum();
        assert_eq!(per_cat, c.total);
    }

    #[test]
    fn install_crabby_linux_applet_is_honest_and_confirmed() {
        let a = applet("install-crabby-linux").expect("installer applet catalogued");
        // Dry-run prototype: Partial, never claimed Available,
        // and the description says so where users read it.
        assert_eq!(a.status, Status::Partial);
        assert!(a.description.contains("dry-run"), "{}", a.description);
        assert!(a.admin);
        let plan = plan_launch("install-crabby-linux", &[]).unwrap();
        assert!(plan.requires_confirmation, "admin applet must confirm");
        assert_eq!(plan.describe(), "crabby-installer");
        // Searchable by the words a user would type.
        assert!(search("install linux", 5)
            .iter()
            .any(|h| h.applet.id == "install-crabby-linux"));
        // Caller-supplied args still refused outright.
        assert!(plan_launch("install-crabby-linux", &["--yes"]).is_err());
    }

    #[test]
    fn category_and_icon_views_cover_everything_once() {
        let blocks = category_view();
        assert_eq!(blocks.len(), Category::ALL.len());
        let grouped: usize = blocks.iter().map(|b| b.applets.len()).sum();
        assert_eq!(grouped, APPLETS.len());
        for b in &blocks {
            assert!(b.task_links.len() <= 3);
            assert!(b.task_links.iter().all(|a| a.status.is_mapped()));
            assert!(b.applets.iter().all(|a| a.category == b.category));
        }
        let flat = icon_view();
        assert_eq!(flat.len(), APPLETS.len());
        let mut names: Vec<&str> = flat.iter().map(|a| a.name).collect();
        let sorted = {
            let mut v = names.clone();
            v.sort();
            v
        };
        assert_eq!(names, sorted);
        names.dedup();
        assert_eq!(names.len(), APPLETS.len());
        // Admin collection is a real, non-empty subset.
        let admin = admin_applets();
        assert!(admin.len() >= 10 && admin.iter().all(|a| a.admin));
    }

    #[test]
    fn layout_geometry_is_pinned() {
        let cat = layout_for(ViewMode::Category, 1080);
        assert!(cat.grouped && cat.show_task_links && cat.columns == 3);
        let large = layout_for(ViewMode::LargeIcons, 896);
        assert_eq!(
            (large.icon_px, large.columns, large.grouped),
            (48, 8, false)
        );
        let small = layout_for(ViewMode::SmallIcons, 660);
        assert_eq!((small.icon_px, small.columns), (16, 3));
        // Narrow windows still get one column, never zero.
        for view in ViewMode::ALL {
            assert_eq!(layout_for(view, 10).columns, 1);
            assert_eq!(ViewMode::from_slug(view.slug()), Some(view));
        }
    }

    #[test]
    fn search_ranks_exact_then_keyword_then_text() {
        let hits = search("sound", 10);
        assert_eq!(hits[0].applet.id, "sound");
        assert_eq!(search("uninstall", 5)[0].applet.id, "programs-and-features");
        assert_eq!(search("Device Manager", 5)[0].applet.id, "device-manager");
        assert_eq!(
            search("appwiz.cpl", 5)[0].applet.id,
            "programs-and-features"
        );
        assert_eq!(search("firewall", 5)[0].applet.id, "windows-firewall");
        assert_eq!(
            search("saved passwords", 5)[0].applet.id,
            "credential-manager"
        );
        // Multi-token and fuzzy fallbacks still find the applet.
        assert!(search("disk partitions", 10)
            .iter()
            .any(|h| h.applet.id == "disk-management"));
        assert!(search("dvcmngr", 10)
            .iter()
            .any(|h| h.applet.id == "device-manager"));
        // Deterministic: same query, same order; scores descending.
        let a = search("settings", 20);
        let b = search("settings", 20);
        assert_eq!(a, b);
        assert!(a.windows(2).all(|w| w[0].score >= w[1].score));
        // Empty query = everything, alphabetical; nonsense = nothing.
        assert_eq!(search("", usize::MAX).len(), APPLETS.len());
        assert!(search("zzzzqqqq", 10).is_empty());
        assert_eq!(search("sound", 1).len(), 1);
    }

    #[test]
    fn launch_plans_are_shell_free_and_allowlisted() {
        let plan = plan_launch("device-manager", &[]).unwrap();
        assert_eq!(
            plan.kind,
            LaunchKind::SiblingBinary {
                program: "crabby-devmgr".into(),
                args: vec![]
            }
        );
        assert!(plan.requires_confirmation, "admin applet must confirm");
        let plan = plan_launch("programs-and-features", &[]).unwrap();
        match &plan.kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/apps#installed")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        assert!(matches!(
            plan_launch("administrative-tools", &[]).unwrap().kind,
            LaunchKind::Collection { filter: "admin" }
        ));
        assert!(
            plan_launch("credential-manager", &[])
                .unwrap()
                .requires_confirmation
        );
        // Round 3 completed the map: no applet is a gap any more.
        assert_eq!(coverage().not_implemented, 0);
        match &plan_launch("speech-recognition", &[]).unwrap().kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/speech#profiles")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        match &plan_launch("fonts", &[]).unwrap().kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/fonts#families")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        assert!(matches!(
            plan_launch("nope", &[]),
            Err(AppletsError::UnknownApplet(_))
        ));
        // Caller-supplied extras are always refused, even benign ones.
        for extra in [&["--help"][..], &["; rm -rf ~"][..], &["x"][..]] {
            assert!(matches!(
                plan_launch("services", extra),
                Err(AppletsError::UnsafeLaunch(_))
            ));
        }
    }

    #[test]
    fn argv_validation_refuses_shell_payloads() {
        for (program, args) in [
            ("sh", &["-c", "id"][..]),
            ("bash", &[][..]),
            ("cmd.exe", &["/c", "dir"][..]),
            ("powershell", &["-Command", "id"][..]),
            ("rundll32", &["shell32.dll,Control_RunDLL"][..]),
            ("control.exe", &["appwiz.cpl"][..]),
            ("sudo", &["crabby-services"][..]),
            ("/usr/bin/crabby-services", &[][..]),
            ("../crabby-services", &[][..]),
            ("not-a-crabby-binary", &[][..]),
            ("crabby-services", &[";id"][..]),
            ("crabby-services", &["$(id)"][..]),
            ("crabby-services", &["a|b"][..]),
            ("crabby-services", &["a&&b"][..]),
            ("crabby-services", &["`id`"][..]),
            ("crabby-services", &["--exec=id"][..]),
            ("crabby-services", &["../../etc/passwd"][..]),
            ("crabby-services", &["https://example.com/x"][..]),
            ("crabby-services", &["two words"][..]),
            ("crabby-services", &[""][..]),
        ] {
            assert!(
                validate_argv(program, args).is_err(),
                "must refuse {program} {args:?}"
            );
        }
        // Registry vocabulary passes.
        assert!(validate_argv("crabby-devmgr", &[]).is_ok());
        assert!(validate_argv("crabby-browser", &["--settings"]).is_ok());
        assert!(validate_argv("crabby-shell", &["--about"]).is_ok());
        // And every catalogue entry already satisfies it.
        for a in APPLETS {
            if let Mapping::Sibling { program, args } = a.mapping {
                assert!(validate_argv(program, args).is_ok(), "{}", a.id);
            }
        }
    }

    #[test]
    fn favourites_recent_and_state_roundtrip() {
        let mut st = UserState::default();
        assert_eq!(st.view, ViewMode::Category);
        assert!(st.toggle_favourite("sound").unwrap());
        assert!(st.toggle_favourite("mouse").unwrap());
        assert!(!st.toggle_favourite("sound").unwrap());
        assert!(st.toggle_favourite("nope").is_err());
        for id in ["sound", "mouse", "sound", "keyboard"] {
            st.record_launch(id).unwrap();
        }
        // Most-recent first, de-duplicated.
        let recent: Vec<&str> = st.recent_applets().iter().map(|a| a.id).collect();
        assert_eq!(recent, ["keyboard", "sound", "mouse"]);
        assert_eq!(st.frequent_applets(1)[0].id, "sound");
        st.view = ViewMode::SmallIcons;
        let back = UserState::deserialize(&st.serialize());
        assert_eq!(back, st);
        // Corrupt / stale files degrade, never crash.
        let messy = UserState::deserialize(
            "view=bogus\nfavourite=sound\nfavourite=gone-applet\nrecent=mouse\nrecent=mouse\n\
             count=sound:notanumber\ncount=mouse:3\nunknown=line\nno-equals\n",
        );
        assert_eq!(messy.view, ViewMode::Category);
        assert_eq!(messy.favourite_applets().len(), 1);
        assert_eq!(messy.recent_applets().len(), 1);
        assert_eq!(messy.launch_counts.get("mouse"), Some(&3));
        // Recent cap holds under churn.
        let mut churn = UserState::default();
        for a in APPLETS.iter().take(MAX_RECENT + 5) {
            churn.record_launch(a.id).unwrap();
        }
        assert_eq!(churn.recent.len(), MAX_RECENT);
    }

    #[test]
    fn credential_model_holds_metadata_never_secrets() {
        let mut vault = CredentialVaultMeta::new();
        let meta = CredentialMeta {
            id: "example-web".into(),
            kind: CredentialKind::Web,
            target: "example.com".into(),
            username_hint: "alice@example.com".into(),
            created_unix: 100,
            modified_unix: 200,
            has_secret: true,
        };
        assert_eq!(meta.redacted_username(), "a***@example.com");
        vault.add(meta.clone()).unwrap();
        assert!(matches!(
            vault.add(meta),
            Err(AppletsError::DuplicateCredential(_))
        ));
        // Targets smuggling credentials are refused.
        for target in [
            "https://alice:hunter2@example.com",
            "example.com?token=x",
            "a b",
            "",
        ] {
            let bad = CredentialMeta {
                id: "bad".into(),
                kind: CredentialKind::Generic,
                target: target.into(),
                username_hint: String::new(),
                created_unix: 0,
                modified_unix: 0,
                has_secret: false,
            };
            assert!(vault.add(bad).is_err(), "must refuse target {target:?}");
        }
        assert_eq!(vault.list_kind(CredentialKind::Web).len(), 1);
        assert!(vault.remove("example-web").is_ok());
        assert!(vault.is_empty());
        assert!(matches!(
            vault.remove("example-web"),
            Err(AppletsError::CredentialNotFound(_))
        ));
    }

    #[test]
    fn agent_is_deny_by_default_and_always_audited() {
        // Default policy: disabled, no rules -> everything denied,
        // even read-only list, even "confirmed".
        let mut gate = AgentGate::new(AgentPolicy::default()).unwrap();
        assert!(gate.list(None, true, 1).is_err());
        assert!(gate.search("sound", 5, true, 2).is_err());
        assert!(gate.launch_plan("sound", true, 3).is_err());
        assert_eq!(gate.audit_log.len(), 3);
        assert!(gate
            .audit_log
            .iter()
            .all(|e| e.decision == AgentDecision::Denied));

        // Enabling alone grants nothing without explicit rules.
        let mut policy = AgentPolicy {
            enabled: true,
            ..AgentPolicy::default()
        };
        let mut gate = AgentGate::new(policy.clone()).unwrap();
        assert!(gate.list(None, false, 4).is_err());

        // Explicit read rules work; write/plan stay gated.
        policy
            .rules
            .insert(AgentAction::ListApplets, AgentRule::Allow);
        policy
            .rules
            .insert(AgentAction::SearchApplets, AgentRule::Allow);
        policy
            .rules
            .insert(AgentAction::GetLaunchPlan, AgentRule::RequireConfirmation);
        let mut gate = AgentGate::new(policy).unwrap();
        assert_eq!(gate.list(None, false, 5).unwrap().len(), APPLETS.len());
        assert_eq!(
            gate.search("sound", 5, false, 6).unwrap()[0].applet.id,
            "sound"
        );
        // Query text is not in the audit line by default.
        assert!(gate
            .audit_log
            .last()
            .unwrap()
            .detail
            .contains("query_len=5"));
        assert!(matches!(
            gate.launch_plan("services", false, 7),
            Err(AppletsError::AgentDenied {
                decision: AgentDecision::NeedsConfirmation,
                ..
            })
        ));
        let plan = gate.launch_plan("services", true, 8).unwrap();
        assert_eq!(plan.describe(), "crabby-services");
        // Favourite toggle has no rule -> denied; state untouched.
        let mut st = UserState::default();
        assert!(gate.toggle_favourite(&mut st, "sound", true, 9).is_err());
        assert!(st.favourites.is_empty());
        // Every attempt above was audited, in order.
        assert_eq!(gate.audit_log.len(), 5);
        assert!(gate.audit_log.iter().all(|e| !e.to_line().contains('\n')));
    }

    #[test]
    fn agent_config_validation_fails_closed() {
        // Enabled without audit is an error, gate refuses to build.
        let mut policy = AgentPolicy {
            enabled: true,
            ..AgentPolicy::default()
        };
        policy.audit.enabled = false;
        assert!(!policy.validate().is_valid());
        assert!(AgentGate::new(policy).is_err());
        // Bad audit paths / caps are errors.
        for path in ["relative.log", "~/../escape.log", "~/dir/"] {
            let mut p = AgentPolicy::default();
            p.audit.log_path = path.into();
            assert!(!p.validate().is_valid(), "path {path}");
        }
        let mut p = AgentPolicy::default();
        p.audit.retention_days = 0;
        assert!(!p.validate().is_valid());
        // Read-only classification is what docs/policy UI rely on.
        assert!(
            AgentAction::ALL
                .iter()
                .filter(|a| !a.is_read_only())
                .count()
                == 1
        );
    }
    #[test]
    fn chunk3_catalogue_counts_and_confirmation_flags() {
        let coverage = coverage();
        assert_eq!(coverage.total, 61);
        assert_eq!(coverage.available, 8);
        assert_eq!(coverage.partial, 9);
        assert_eq!(coverage.model_only, 44);
        assert_eq!(coverage.not_implemented, 0);
        assert_eq!(admin_applets().len(), 24);
        // Every admin applet and Credential Manager requires
        // confirmation; no other applet does.
        for a in APPLETS {
            let plan = plan_launch(a.id, &[]).unwrap();
            assert_eq!(
                plan.requires_confirmation,
                a.admin || a.id == "credential-manager",
                "{}",
                a.id
            );
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn meta(hint: &str) -> CredentialMeta {
        CredentialMeta {
            id: "x".into(),
            kind: CredentialKind::Generic,
            target: "example.com".into(),
            username_hint: hint.into(),
            created_unix: 0,
            modified_unix: 0,
            has_secret: false,
        }
    }
    #[test]
    fn redacted_username_multibyte_first_char_never_panics() {
        assert_eq!(
            meta("\u{e9}lise@example.com").redacted_username(),
            "\u{e9}***@example.com"
        );
        assert_eq!(meta("\u{e9}\u{e9}\u{e9}").redacted_username(), "\u{e9}***");
        assert_eq!(meta("\u{1f600}abc").redacted_username(), "\u{1f600}***");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_unknown_favourites_must_not_crowd_out_known() {
        // Unknown ids must not consume the favourites/recent caps
        // before pruning, crowding out a later known applet.
        let mut text = String::new();
        for i in 0..MAX_FAVOURITES {
            text.push_str(&format!("favourite=unknown-{i}\n"));
        }
        text.push_str("favourite=sound\n");
        for i in 0..MAX_RECENT {
            text.push_str(&format!("recent=unknown-{i}\n"));
        }
        text.push_str("recent=sound\n");
        let st = UserState::deserialize(&text);
        assert!(
            st.favourites.contains("sound"),
            "unknown favourites crowded out sound: {:?}",
            st.favourites
        );
        assert!(
            st.recent.iter().any(|id| id == "sound"),
            "unknown recents crowded out sound: {:?}",
            st.recent
        );
    }
}
