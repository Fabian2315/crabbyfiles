//! Round-4 guarded planning models for the Storage Spaces,
//! Optimize Drives, and Color Management applets.
//!
//! The earlier applet modules model stored state; this module
//! answers the next question — "what would happen if the user
//! asked for this?" — without doing any of it. Every planner
//! here is pure: it performs no I/O, spawns no helper, touches
//! no disk, filesystem, display, or daemon, and returns either
//! a plan describing the steps an integrator *would* take or
//! the full list of reasons the request is refused. Facts the
//! planner cannot check itself (whether a disk is really the
//! boot disk, whether an ICC header is really valid) are
//! supplied by the caller and documented as caller-supplied;
//! a plan is only as trustworthy as those inputs.
//!
//! Honesty rules carried over from the state modules:
//!
//! * Storage Spaces: system/boot disks are never pool members,
//!   and members holding data are refused unless the caller
//!   passes an explicit erasure acknowledgement. Capacity
//!   figures are conservative estimates (see
//!   [`plan_storage_pool`]), never promises about a real layout.
//! * Optimize: SSD/NVMe media get TRIM and never defrag, and
//!   only on filesystems this planner allowlists; spinning
//!   disks are merely *defrag-eligible* on the filesystems
//!   where defragmentation is a meaningful operation — the
//!   planner does not know fragmentation and does not claim
//!   defrag is needed. Unknown media is skipped with the
//!   reason stated rather than guessed at.
//! * Color: assignment steps name the colord-style device id
//!   an integrator would use, but colord is not driven from
//!   here and no profile file is read; the header-validity
//!   flag is the caller's word.

pub const MAX_POOL_MEMBERS: usize = 64;
pub const MAX_OPTIMIZE_DRIVES: usize = 64;
pub const MAX_DISPLAYS: usize = 64;
pub const MAX_ICC_PROFILES: usize = 256;
pub const MAX_COLOR_ASSIGNMENTS: usize = 64;
pub const MAX_PLAN_ID_LEN: usize = 128;
pub const MAX_PLAN_NAME_LEN: usize = 128;
pub const MAX_MOUNT_LEN: usize = 512;
pub const MAX_FILESYSTEM_LEN: usize = 32;
pub const MAX_PROFILE_PATH_LEN: usize = 4096;
/// Largest ICC profile this planner accepts (16 MiB). Real
/// display profiles are far smaller; anything bigger is a
/// caller bug or a hostile file, not a profile to assign.
pub const MAX_ICC_PROFILE_BYTES: u64 = 16 * 1024 * 1024;
/// Free-space floor (percent of size) below which an optimize
/// step carries a low-free-space warning. Exactly at the floor
/// does not warn.
pub const LOW_FREE_SPACE_PERCENT: u64 = 5;

// ------------------------------------------------------------ shared media

/// Physical media kind of a pool member or optimize target, as
/// reported by the caller's inventory. `Unknown` is a real
/// answer, not a gap to paper over: planners refuse or skip
/// rather than guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberMedia {
    Hdd,
    Ssd,
    Nvme,
    Unknown,
}

impl MemberMedia {
    pub fn slug(self) -> &'static str {
        match self {
            MemberMedia::Hdd => "hdd",
            MemberMedia::Ssd => "ssd",
            MemberMedia::Nvme => "nvme",
            MemberMedia::Unknown => "unknown",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            MemberMedia::Hdd => "Hard disk drive",
            MemberMedia::Ssd => "Solid state drive",
            MemberMedia::Nvme => "NVMe drive",
            MemberMedia::Unknown => "Unknown media",
        }
    }
    pub fn from_slug(s: &str) -> Option<MemberMedia> {
        match s {
            "hdd" => Some(MemberMedia::Hdd),
            "ssd" => Some(MemberMedia::Ssd),
            "nvme" => Some(MemberMedia::Nvme),
            "unknown" => Some(MemberMedia::Unknown),
            _ => None,
        }
    }
    /// Flash media that takes TRIM and must never be defragged.
    pub fn is_flash(self) -> bool {
        matches!(self, MemberMedia::Ssd | MemberMedia::Nvme)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_PLAN_ID_LEN && id.chars().all(|c| !c.is_control())
}

// ------------------------------------------------------------ storage spaces

/// Resiliency requested for a planned pool. Mirrors
/// `settings_storage_spaces::Resiliency`; kept separate so this
/// planning module stays dependency-free within the crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolResiliency {
    /// Striped, no redundancy: full capacity, zero fault tolerance.
    Simple,
    /// Two-way mirror: survives one disk loss.
    Mirror,
    /// Single parity: survives one disk loss.
    Parity,
}

impl PoolResiliency {
    pub fn slug(self) -> &'static str {
        match self {
            PoolResiliency::Simple => "simple",
            PoolResiliency::Mirror => "mirror",
            PoolResiliency::Parity => "parity",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PoolResiliency::Simple => "Simple (no resiliency)",
            PoolResiliency::Mirror => "Two-way mirror",
            PoolResiliency::Parity => "Parity",
        }
    }
    pub fn from_slug(s: &str) -> Option<PoolResiliency> {
        match s {
            "simple" => Some(PoolResiliency::Simple),
            "mirror" => Some(PoolResiliency::Mirror),
            "parity" => Some(PoolResiliency::Parity),
            _ => None,
        }
    }
    /// Minimum members before this resiliency can be created.
    pub fn min_members(self) -> usize {
        match self {
            PoolResiliency::Simple => 1,
            PoolResiliency::Mirror => 2,
            PoolResiliency::Parity => 3,
        }
    }
    /// Member failures the planned pool survives without data loss.
    pub fn fault_tolerance(self) -> usize {
        match self {
            PoolResiliency::Simple => 0,
            PoolResiliency::Mirror | PoolResiliency::Parity => 1,
        }
    }
}

/// One candidate pool member, as inventoried by the caller.
/// `is_system` / `is_boot` / `has_data` are caller-supplied
/// facts; the planner trusts them and refuses on them, but
/// cannot verify them without touching hardware, which it
/// never does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolMember {
    pub id: String,
    pub size_bytes: u64,
    pub media: MemberMedia,
    /// Holds the running system; never a pool member.
    pub is_system: bool,
    /// Holds boot files; never a pool member.
    pub is_boot: bool,
    /// Holds existing data that pooling would erase.
    pub has_data: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPlanRequest {
    pub members: Vec<PoolMember>,
    pub resiliency: PoolResiliency,
    /// Explicit acknowledgement that members with `has_data`
    /// will be erased. Without it such members refuse the plan.
    pub acknowledge_data_erasure: bool,
}

/// A non-blocking concern attached to an accepted pool plan.
/// Warnings are for the confirmation UI to show, not fine
/// print to hide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolWarning {
    /// Known media kinds differ across members; the pool will
    /// run at the slowest member's character.
    MixedMedia,
    /// These members' media kind is unknown, so performance
    /// and suitability cannot be assessed.
    UnknownMedia { member_ids: Vec<String> },
    /// Member sizes differ; under the smallest-member capacity
    /// rule the excess on larger members is not usable by
    /// this resiliency layout.
    UnevenMemberSizes {
        smallest_bytes: u64,
        largest_bytes: u64,
    },
    /// Odd member count for a two-way mirror: one member
    /// cannot form a pair under the conservative capacity rule.
    OddMemberCountForMirror { member_count: usize },
    /// These members hold data and will be erased; present
    /// only when the caller acknowledged erasure.
    DataErasureAcknowledged { member_ids: Vec<String> },
}

impl std::fmt::Display for PoolWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolWarning::MixedMedia => {
                write!(f, "pool mixes media kinds; expect slowest-member behaviour")
            }
            PoolWarning::UnknownMedia { member_ids } => {
                write!(f, "media kind unknown for: {}", member_ids.join(", "))
            }
            PoolWarning::UnevenMemberSizes {
                smallest_bytes,
                largest_bytes,
            } => write!(
                f,
                "member sizes differ ({smallest_bytes} to {largest_bytes} bytes); \
                 capacity follows the smallest member"
            ),
            PoolWarning::OddMemberCountForMirror { member_count } => write!(
                f,
                "{member_count} members cannot all pair up for a two-way mirror"
            ),
            PoolWarning::DataErasureAcknowledged { member_ids } => write!(
                f,
                "existing data will be erased on: {}",
                member_ids.join(", ")
            ),
        }
    }
}

/// Why a pool plan was refused. Planners collect every refusal
/// that applies instead of stopping at the first, so the UI can
/// show the whole list at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolRefusal {
    TooFewMembers {
        resiliency: PoolResiliency,
        have: usize,
        need: usize,
    },
    TooManyMembers {
        have: usize,
        max: usize,
    },
    InvalidMemberId {
        id: String,
    },
    DuplicateMemberId {
        id: String,
    },
    ZeroSizeMember {
        id: String,
    },
    SystemMember {
        id: String,
    },
    BootMember {
        id: String,
    },
    /// Members hold data and the caller did not acknowledge
    /// that pooling erases them.
    DataErasureNotAcknowledged {
        member_ids: Vec<String>,
    },
    /// Member sizes sum past `u64`; the inventory is not
    /// credible and no capacity figure would be honest.
    CapacityOverflow,
}

impl std::fmt::Display for PoolRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolRefusal::TooFewMembers {
                resiliency,
                have,
                need,
            } => write!(
                f,
                "{} needs at least {need} members, request has {have}",
                resiliency.label()
            ),
            PoolRefusal::TooManyMembers { have, max } => {
                write!(f, "request has {have} members (max {max})")
            }
            PoolRefusal::InvalidMemberId { id } => write!(f, "invalid member id: {id:?}"),
            PoolRefusal::DuplicateMemberId { id } => {
                write!(f, "member {id} appears more than once")
            }
            PoolRefusal::ZeroSizeMember { id } => write!(f, "member {id} reports zero size"),
            PoolRefusal::SystemMember { id } => {
                write!(
                    f,
                    "member {id} holds the running system and cannot be pooled"
                )
            }
            PoolRefusal::BootMember { id } => {
                write!(f, "member {id} holds boot files and cannot be pooled")
            }
            PoolRefusal::DataErasureNotAcknowledged { member_ids } => write!(
                f,
                "members hold data that pooling would erase ({}); \
                 explicit acknowledgement required",
                member_ids.join(", ")
            ),
            PoolRefusal::CapacityOverflow => {
                write!(f, "member sizes overflow capacity arithmetic")
            }
        }
    }
}
impl std::error::Error for PoolRefusal {}

/// An accepted Storage Spaces pool plan. Planning only:
/// nothing here creates a pool, and `usable_bytes` is a
/// conservative estimate for the confirmation UI, not a
/// guarantee about any real layout engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePoolPlan {
    pub resiliency: PoolResiliency,
    /// Member ids in request order.
    pub member_ids: Vec<String>,
    /// Sum of member sizes.
    pub raw_bytes: u64,
    /// Estimated usable capacity under the rules documented on
    /// [`plan_storage_pool`].
    pub usable_bytes: u64,
    /// `raw_bytes - usable_bytes`: redundancy plus capacity
    /// stranded by the smallest-member rule.
    pub wasted_bytes: u64,
    pub fault_tolerance: usize,
    pub warnings: Vec<PoolWarning>,
}

/// Plan a Storage Spaces pool, or refuse with every reason.
///
/// Validation: at least the resiliency's minimum members
/// (Simple 1, Mirror 2, Parity 3), at most
/// [`MAX_POOL_MEMBERS`], ids valid and unique, no zero-size
/// members, no system or boot members, and members holding
/// data only with `acknowledge_data_erasure` set.
///
/// Capacity rules (deliberately conservative — a real layout
/// may do better with uneven members, never worse than this
/// estimate promises):
///
/// * Simple: sum of member sizes.
/// * Mirror: smallest member × floor(members / 2) pairs.
/// * Parity: smallest member × (members − 1).
pub fn plan_storage_pool(request: &PoolPlanRequest) -> Result<StoragePoolPlan, Vec<PoolRefusal>> {
    let members = &request.members;
    let mut refusals: Vec<PoolRefusal> = Vec::new();

    if members.len() < request.resiliency.min_members() {
        refusals.push(PoolRefusal::TooFewMembers {
            resiliency: request.resiliency,
            have: members.len(),
            need: request.resiliency.min_members(),
        });
    }
    if members.len() > MAX_POOL_MEMBERS {
        refusals.push(PoolRefusal::TooManyMembers {
            have: members.len(),
            max: MAX_POOL_MEMBERS,
        });
        // Bounded refusal (proof18): validating a hostile
        // inventory member-by-member is quadratic work and
        // unbounded refusal allocation — exactly what the
        // cap exists to prevent.
        return Err(refusals);
    }

    let mut seen: Vec<&str> = Vec::new();
    for member in members {
        if !valid_id(&member.id) {
            refusals.push(PoolRefusal::InvalidMemberId {
                id: member.id.clone(),
            });
        }
        if seen.contains(&member.id.as_str()) {
            let refusal = PoolRefusal::DuplicateMemberId {
                id: member.id.clone(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        } else {
            seen.push(member.id.as_str());
        }
        if member.size_bytes == 0 {
            refusals.push(PoolRefusal::ZeroSizeMember {
                id: member.id.clone(),
            });
        }
        if member.is_system {
            refusals.push(PoolRefusal::SystemMember {
                id: member.id.clone(),
            });
        }
        if member.is_boot {
            refusals.push(PoolRefusal::BootMember {
                id: member.id.clone(),
            });
        }
    }

    let with_data: Vec<String> = members
        .iter()
        .filter(|m| m.has_data)
        .map(|m| m.id.clone())
        .collect();
    if !with_data.is_empty() && !request.acknowledge_data_erasure {
        refusals.push(PoolRefusal::DataErasureNotAcknowledged {
            member_ids: with_data.clone(),
        });
    }

    let mut raw_bytes: u64 = 0;
    for member in members {
        match raw_bytes.checked_add(member.size_bytes) {
            Some(sum) => raw_bytes = sum,
            None => {
                refusals.push(PoolRefusal::CapacityOverflow);
                break;
            }
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    // Accepted plans always have at least one member (every
    // resiliency minimum is >= 1), so min/max exist; the
    // fallbacks keep this panic-free regardless.
    let smallest = members.iter().map(|m| m.size_bytes).min().unwrap_or(0);
    let largest = members.iter().map(|m| m.size_bytes).max().unwrap_or(0);
    let count = members.len() as u64;
    let usable_bytes = match request.resiliency {
        PoolResiliency::Simple => raw_bytes,
        PoolResiliency::Mirror => smallest.saturating_mul(count / 2),
        PoolResiliency::Parity => smallest.saturating_mul(count.saturating_sub(1)),
    };

    let mut warnings: Vec<PoolWarning> = Vec::new();
    let mut known_kinds: Vec<MemberMedia> = Vec::new();
    for member in members {
        if member.media != MemberMedia::Unknown && !known_kinds.contains(&member.media) {
            known_kinds.push(member.media);
        }
    }
    if known_kinds.len() > 1 {
        warnings.push(PoolWarning::MixedMedia);
    }
    let unknown: Vec<String> = members
        .iter()
        .filter(|m| m.media == MemberMedia::Unknown)
        .map(|m| m.id.clone())
        .collect();
    if !unknown.is_empty() {
        warnings.push(PoolWarning::UnknownMedia {
            member_ids: unknown,
        });
    }
    if smallest != largest && request.resiliency != PoolResiliency::Simple {
        warnings.push(PoolWarning::UnevenMemberSizes {
            smallest_bytes: smallest,
            largest_bytes: largest,
        });
    }
    if request.resiliency == PoolResiliency::Mirror && members.len() % 2 == 1 {
        warnings.push(PoolWarning::OddMemberCountForMirror {
            member_count: members.len(),
        });
    }
    if !with_data.is_empty() {
        // Reaching here means erasure was acknowledged.
        warnings.push(PoolWarning::DataErasureAcknowledged {
            member_ids: with_data,
        });
    }

    Ok(StoragePoolPlan {
        resiliency: request.resiliency,
        member_ids: members.iter().map(|m| m.id.clone()).collect(),
        raw_bytes,
        usable_bytes,
        wasted_bytes: raw_bytes.saturating_sub(usable_bytes),
        fault_tolerance: request.resiliency.fault_tolerance(),
        warnings,
    })
}

// ------------------------------------------------------------ optimize

/// Filesystems this planner allowlists for TRIM on flash
/// media. Other filesystems may support discard through a
/// helper, but the planner only plans what it can state
/// plainly; anything else is a skip with the reason shown.
pub const TRIM_FILESYSTEMS: [&str; 4] = ["ext4", "btrfs", "xfs", "f2fs"];
/// Filesystems where defragmenting a spinning disk is a
/// meaningful, supported operation for this planner.
pub const DEFRAG_FILESYSTEMS: [&str; 3] = ["ntfs", "vfat", "exfat"];

/// One drive considered for optimization, as inventoried by
/// the caller. Sizes are caller-supplied; nothing is stat'ed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptimizeDriveInput {
    /// Mount point (or stable volume path) identifying the drive.
    pub mount: String,
    /// Filesystem name as reported by the inventory, e.g.
    /// `ext4`. Matched case-insensitively after trimming.
    pub filesystem: String,
    pub media: MemberMedia,
    pub size_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptimizeStepKind {
    /// Flash media on a TRIM-allowlisted filesystem.
    Trim,
    /// Spinning disk on a defrag-meaningful filesystem.
    /// "Eligible" only: the planner does not measure
    /// fragmentation and does not claim defrag is needed.
    DefragEligible,
    /// No action planned; the step's reason says why.
    Skip,
}

impl OptimizeStepKind {
    pub fn slug(self) -> &'static str {
        match self {
            OptimizeStepKind::Trim => "trim",
            OptimizeStepKind::DefragEligible => "defrag-eligible",
            OptimizeStepKind::Skip => "skip",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            OptimizeStepKind::Trim => "Trim",
            OptimizeStepKind::DefragEligible => "Defragment (eligible)",
            OptimizeStepKind::Skip => "Skip",
        }
    }
    /// Execution order rank: trims first (quick, frees blocks),
    /// then defrag-eligible drives, then skips for display.
    fn rank(self) -> u8 {
        match self {
            OptimizeStepKind::Trim => 0,
            OptimizeStepKind::DefragEligible => 1,
            OptimizeStepKind::Skip => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptimizeWarning {
    /// Free space below [`LOW_FREE_SPACE_PERCENT`] of size;
    /// optimization has little room to work and the drive
    /// needs attention beyond this plan.
    LowFreeSpace { free_bytes: u64, size_bytes: u64 },
}

impl std::fmt::Display for OptimizeWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OptimizeWarning::LowFreeSpace {
                free_bytes,
                size_bytes,
            } => {
                let pct = if *size_bytes == 0 {
                    0
                } else {
                    (u128::from(*free_bytes) * 100 / u128::from(*size_bytes)) as u64
                };
                write!(f, "only {pct}% free ({free_bytes} of {size_bytes} bytes)")
            }
        }
    }
}

/// One ordered step of an optimize plan. Planning only: the
/// integrator's privileged helper would run trim/defrag and
/// report results; this module runs neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptimizeStep {
    pub mount: String,
    /// Normalized (trimmed, lowercased) filesystem name.
    pub filesystem: String,
    pub media: MemberMedia,
    pub kind: OptimizeStepKind,
    /// User-visible reason this step is what it is.
    pub reason: String,
    pub warnings: Vec<OptimizeWarning>,
}

/// Structural reasons an optimize request cannot be planned
/// at all. Per-drive ineligibility is not a refusal; it is a
/// [`OptimizeStepKind::Skip`] step with its reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptimizeRefusal {
    NoDrives,
    TooManyDrives {
        have: usize,
        max: usize,
    },
    InvalidMount {
        mount: String,
    },
    DuplicateMount {
        mount: String,
    },
    InvalidFilesystem {
        mount: String,
        filesystem: String,
    },
    ZeroSizeDrive {
        mount: String,
    },
    FreeExceedsSize {
        mount: String,
        free_bytes: u64,
        size_bytes: u64,
    },
}

impl std::fmt::Display for OptimizeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OptimizeRefusal::NoDrives => write!(f, "no drives supplied to plan for"),
            OptimizeRefusal::TooManyDrives { have, max } => {
                write!(f, "request has {have} drives (max {max})")
            }
            OptimizeRefusal::InvalidMount { mount } => {
                write!(f, "invalid mount point: {mount:?}")
            }
            OptimizeRefusal::DuplicateMount { mount } => {
                write!(f, "mount {mount} appears more than once")
            }
            OptimizeRefusal::InvalidFilesystem { mount, filesystem } => {
                write!(f, "drive {mount} reports invalid filesystem {filesystem:?}")
            }
            OptimizeRefusal::ZeroSizeDrive { mount } => {
                write!(f, "drive {mount} reports zero size")
            }
            OptimizeRefusal::FreeExceedsSize {
                mount,
                free_bytes,
                size_bytes,
            } => write!(
                f,
                "drive {mount} reports {free_bytes} free of {size_bytes} bytes"
            ),
        }
    }
}
impl std::error::Error for OptimizeRefusal {}

/// An accepted optimize plan: every supplied drive appears
/// exactly once, ordered trims first, then defrag-eligible,
/// then skips, preserving request order within each group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptimizePlan {
    pub steps: Vec<OptimizeStep>,
}

impl OptimizePlan {
    pub fn count(&self, kind: OptimizeStepKind) -> usize {
        self.steps.iter().filter(|s| s.kind == kind).count()
    }
    /// Steps that would actually do work if an integrator ran
    /// the plan (trims and defrag-eligible drives).
    pub fn actionable(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| s.kind != OptimizeStepKind::Skip)
            .count()
    }
}

/// Plan optimization for the supplied drives, or refuse with
/// every structural reason. Eligibility per drive:
///
/// * SSD/NVMe + ext4/btrfs/xfs/f2fs → [`OptimizeStepKind::Trim`]
/// * SSD/NVMe + any other filesystem → skip (TRIM not
///   allowlisted there by this planner; flash is never
///   defragged as a fallback)
/// * HDD + ntfs/vfat/exfat → [`OptimizeStepKind::DefragEligible`]
/// * HDD + any other filesystem → skip
/// * Unknown media → skip, refusing to guess trim vs defrag
///
/// Drives under [`LOW_FREE_SPACE_PERCENT`] free carry a
/// warning whatever their step kind.
pub fn plan_optimize(drives: &[OptimizeDriveInput]) -> Result<OptimizePlan, Vec<OptimizeRefusal>> {
    let mut refusals: Vec<OptimizeRefusal> = Vec::new();
    if drives.is_empty() {
        refusals.push(OptimizeRefusal::NoDrives);
    }
    if drives.len() > MAX_OPTIMIZE_DRIVES {
        refusals.push(OptimizeRefusal::TooManyDrives {
            have: drives.len(),
            max: MAX_OPTIMIZE_DRIVES,
        });
    }

    let mut seen_mounts: Vec<String> = Vec::new();
    for drive in drives {
        let mount = drive.mount.trim();
        if mount.is_empty() || mount.len() > MAX_MOUNT_LEN || mount.chars().any(|c| c.is_control())
        {
            refusals.push(OptimizeRefusal::InvalidMount {
                mount: drive.mount.clone(),
            });
        }
        if seen_mounts.iter().any(|m| m == mount) {
            let refusal = OptimizeRefusal::DuplicateMount {
                mount: mount.to_string(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        } else {
            seen_mounts.push(mount.to_string());
        }
        let filesystem = drive.filesystem.trim();
        if filesystem.is_empty()
            || filesystem.len() > MAX_FILESYSTEM_LEN
            || filesystem
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            refusals.push(OptimizeRefusal::InvalidFilesystem {
                mount: mount.to_string(),
                filesystem: drive.filesystem.clone(),
            });
        }
        if drive.size_bytes == 0 {
            refusals.push(OptimizeRefusal::ZeroSizeDrive {
                mount: mount.to_string(),
            });
        } else if drive.free_bytes > drive.size_bytes {
            refusals.push(OptimizeRefusal::FreeExceedsSize {
                mount: mount.to_string(),
                free_bytes: drive.free_bytes,
                size_bytes: drive.size_bytes,
            });
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    let mut steps: Vec<OptimizeStep> = drives
        .iter()
        .map(|drive| {
            let filesystem = drive.filesystem.trim().to_ascii_lowercase();
            let (kind, reason) = match drive.media {
                MemberMedia::Ssd | MemberMedia::Nvme => {
                    if TRIM_FILESYSTEMS.contains(&filesystem.as_str()) {
                        (
                            OptimizeStepKind::Trim,
                            format!(
                                "{} on {filesystem}: trim unused blocks; flash is never defragmented",
                                drive.media.label()
                            ),
                        )
                    } else {
                        (
                            OptimizeStepKind::Skip,
                            format!(
                                "{} on {filesystem}: trim is only planned for {}; \
                                 flash is never defragmented as a fallback",
                                drive.media.label(),
                                TRIM_FILESYSTEMS.join("/")
                            ),
                        )
                    }
                }
                MemberMedia::Hdd => {
                    if DEFRAG_FILESYSTEMS.contains(&filesystem.as_str()) {
                        (
                            OptimizeStepKind::DefragEligible,
                            format!(
                                "hard disk on {filesystem}: eligible for defragmentation; \
                                 fragmentation not measured by this planner"
                            ),
                        )
                    } else {
                        (
                            OptimizeStepKind::Skip,
                            format!(
                                "hard disk on {filesystem}: defragmentation is only planned for {}",
                                DEFRAG_FILESYSTEMS.join("/")
                            ),
                        )
                    }
                }
                MemberMedia::Unknown => (
                    OptimizeStepKind::Skip,
                    "media kind unknown; refusing to guess trim vs defrag".to_string(),
                ),
            };
            let mut warnings = Vec::new();
            // u128 math: free/size are caller-supplied u64s and
            // the percentage comparison must not overflow.
            if u128::from(drive.free_bytes) * 100
                < u128::from(drive.size_bytes) * u128::from(LOW_FREE_SPACE_PERCENT)
            {
                warnings.push(OptimizeWarning::LowFreeSpace {
                    free_bytes: drive.free_bytes,
                    size_bytes: drive.size_bytes,
                });
            }
            OptimizeStep {
                mount: drive.mount.trim().to_string(),
                filesystem,
                media: drive.media,
                kind,
                reason,
                warnings,
            }
        })
        .collect();
    // Stable sort: request order survives within each group.
    steps.sort_by_key(|step| step.kind.rank());
    Ok(OptimizePlan { steps })
}

// ------------------------------------------------------------ color

/// One display an ICC profile could be assigned to. `id` is
/// the connector-style identifier (e.g. `DP-1`, `eDP-1`) the
/// colord device id is built from, so it is restricted to
/// characters that survive that embedding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInput {
    pub id: String,
    pub name: String,
}

/// One ICC profile in the caller's inventory. The planner
/// reads no file: `size_bytes` and `valid_header` are
/// caller-supplied facts, checked for plausibility only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IccProfileInput {
    pub id: String,
    pub path: String,
    pub size_bytes: u64,
    /// Caller's word that the profile header parsed as ICC.
    pub valid_header: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorAssignmentInput {
    pub display_id: String,
    pub profile_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorPlanRequest {
    pub displays: Vec<DisplayInput>,
    pub profiles: Vec<IccProfileInput>,
    pub assignments: Vec<ColorAssignmentInput>,
}

/// One planned profile assignment. Planning only: the
/// `colord_device_id` names the device an integrator would
/// address through colord, but colord is not driven by this
/// module and nothing is assigned by producing this step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorAssignmentStep {
    pub display_id: String,
    pub display_name: String,
    pub profile_id: String,
    pub profile_path: String,
    /// Colord-style device id, `xrandr-<display id>`.
    pub colord_device_id: String,
    /// User-visible description, stating the planning limit.
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColorRefusal {
    NoAssignments,
    TooManyDisplays { have: usize, max: usize },
    TooManyProfiles { have: usize, max: usize },
    TooManyAssignments { have: usize, max: usize },
    InvalidDisplayId { id: String },
    DuplicateDisplayId { id: String },
    InvalidDisplayName { id: String },
    InvalidProfileId { id: String },
    DuplicateProfileId { id: String },
    UnknownDisplayId { id: String },
    UnknownProfileId { id: String },
    DuplicateDisplayAssignment { display_id: String },
    ProfilePathNotAbsolute { profile_id: String, path: String },
    ProfilePathHasParentComponent { profile_id: String, path: String },
    ProfilePathInvalid { profile_id: String, path: String },
    ProfileSizeOutOfRange { profile_id: String, size_bytes: u64 },
    InvalidProfileHeader { profile_id: String },
}

impl std::fmt::Display for ColorRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorRefusal::NoAssignments => write!(f, "no assignments supplied to plan"),
            ColorRefusal::TooManyDisplays { have, max } => {
                write!(f, "request has {have} displays (max {max})")
            }
            ColorRefusal::TooManyProfiles { have, max } => {
                write!(f, "request has {have} profiles (max {max})")
            }
            ColorRefusal::TooManyAssignments { have, max } => {
                write!(f, "request has {have} assignments (max {max})")
            }
            ColorRefusal::InvalidDisplayId { id } => {
                write!(f, "invalid display id: {id:?}")
            }
            ColorRefusal::DuplicateDisplayId { id } => {
                write!(f, "display {id} appears more than once")
            }
            ColorRefusal::InvalidDisplayName { id } => {
                write!(f, "display {id} has an empty or invalid name")
            }
            ColorRefusal::InvalidProfileId { id } => {
                write!(f, "invalid profile id: {id:?}")
            }
            ColorRefusal::DuplicateProfileId { id } => {
                write!(f, "profile {id} appears more than once")
            }
            ColorRefusal::UnknownDisplayId { id } => {
                write!(f, "assignment names unknown display {id}")
            }
            ColorRefusal::UnknownProfileId { id } => {
                write!(f, "assignment names unknown profile {id}")
            }
            ColorRefusal::DuplicateDisplayAssignment { display_id } => {
                write!(f, "display {display_id} is assigned more than one profile")
            }
            ColorRefusal::ProfilePathNotAbsolute { profile_id, path } => {
                write!(f, "profile {profile_id} path is not absolute: {path:?}")
            }
            ColorRefusal::ProfilePathHasParentComponent { profile_id, path } => {
                write!(f, "profile {profile_id} path contains '..': {path:?}")
            }
            ColorRefusal::ProfilePathInvalid { profile_id, path } => {
                write!(f, "profile {profile_id} path is invalid: {path:?}")
            }
            ColorRefusal::ProfileSizeOutOfRange {
                profile_id,
                size_bytes,
            } => write!(
                f,
                "profile {profile_id} is {size_bytes} bytes \
                 (accepted 1..={MAX_ICC_PROFILE_BYTES})"
            ),
            ColorRefusal::InvalidProfileHeader { profile_id } => {
                write!(f, "profile {profile_id} header did not validate as ICC")
            }
        }
    }
}
impl std::error::Error for ColorRefusal {}

/// An accepted color assignment plan, steps in request order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorPlan {
    pub steps: Vec<ColorAssignmentStep>,
}

fn valid_display_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PLAN_ID_LEN
        && !id.starts_with(['.', '-'])
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Plan ICC profile assignments to displays, or refuse with
/// every reason. Validation: bounded inventory sizes, display
/// and profile ids valid and unique (duplicates refuse even
/// if unassigned, since lookup would be ambiguous), every
/// assignment names a known display and profile, no display
/// assigned twice, and each *assigned* profile has an
/// absolute path with no `..` component, a size within
/// `1..=`[`MAX_ICC_PROFILE_BYTES`], and a caller-validated
/// header. Unassigned profiles are inventory, not part of the
/// plan, and are not path/size/header checked.
pub fn plan_color_assignments(request: &ColorPlanRequest) -> Result<ColorPlan, Vec<ColorRefusal>> {
    let mut refusals: Vec<ColorRefusal> = Vec::new();
    if request.assignments.is_empty() {
        refusals.push(ColorRefusal::NoAssignments);
    }
    if request.displays.len() > MAX_DISPLAYS {
        refusals.push(ColorRefusal::TooManyDisplays {
            have: request.displays.len(),
            max: MAX_DISPLAYS,
        });
    }
    if request.profiles.len() > MAX_ICC_PROFILES {
        refusals.push(ColorRefusal::TooManyProfiles {
            have: request.profiles.len(),
            max: MAX_ICC_PROFILES,
        });
    }
    if request.assignments.len() > MAX_COLOR_ASSIGNMENTS {
        refusals.push(ColorRefusal::TooManyAssignments {
            have: request.assignments.len(),
            max: MAX_COLOR_ASSIGNMENTS,
        });
    }

    let mut seen_displays: Vec<&str> = Vec::new();
    for display in &request.displays {
        if !valid_display_id(&display.id) {
            refusals.push(ColorRefusal::InvalidDisplayId {
                id: display.id.clone(),
            });
        }
        if seen_displays.contains(&display.id.as_str()) {
            let refusal = ColorRefusal::DuplicateDisplayId {
                id: display.id.clone(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        } else {
            seen_displays.push(display.id.as_str());
        }
        let name = display.name.trim();
        if name.is_empty() || name.len() > MAX_PLAN_NAME_LEN || name.chars().any(|c| c.is_control())
        {
            refusals.push(ColorRefusal::InvalidDisplayName {
                id: display.id.clone(),
            });
        }
    }

    let mut seen_profiles: Vec<&str> = Vec::new();
    for profile in &request.profiles {
        if !valid_id(&profile.id) {
            refusals.push(ColorRefusal::InvalidProfileId {
                id: profile.id.clone(),
            });
        }
        if seen_profiles.contains(&profile.id.as_str()) {
            let refusal = ColorRefusal::DuplicateProfileId {
                id: profile.id.clone(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        } else {
            seen_profiles.push(profile.id.as_str());
        }
    }

    let mut assigned_displays: Vec<&str> = Vec::new();
    let mut checked_profiles: Vec<&str> = Vec::new();
    for assignment in &request.assignments {
        let display = request
            .displays
            .iter()
            .find(|d| d.id == assignment.display_id);
        if display.is_none() {
            let refusal = ColorRefusal::UnknownDisplayId {
                id: assignment.display_id.clone(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        }
        if assigned_displays.contains(&assignment.display_id.as_str()) {
            let refusal = ColorRefusal::DuplicateDisplayAssignment {
                display_id: assignment.display_id.clone(),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        } else {
            assigned_displays.push(assignment.display_id.as_str());
        }

        let profile = request
            .profiles
            .iter()
            .find(|p| p.id == assignment.profile_id);
        match profile {
            None => {
                let refusal = ColorRefusal::UnknownProfileId {
                    id: assignment.profile_id.clone(),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            }
            Some(profile) => {
                // One check per profile even if several displays
                // share it, so refusals are not repeated.
                if checked_profiles.contains(&profile.id.as_str()) {
                    continue;
                }
                checked_profiles.push(profile.id.as_str());
                check_assigned_profile(profile, &mut refusals);
            }
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    let mut steps = Vec::new();
    for assignment in &request.assignments {
        // Both lookups succeeded during validation; the
        // `if let` keeps construction panic-free regardless.
        let display = request
            .displays
            .iter()
            .find(|d| d.id == assignment.display_id);
        let profile = request
            .profiles
            .iter()
            .find(|p| p.id == assignment.profile_id);
        if let (Some(display), Some(profile)) = (display, profile) {
            let colord_device_id = format!("xrandr-{}", display.id);
            steps.push(ColorAssignmentStep {
                display_id: display.id.clone(),
                display_name: display.name.trim().to_string(),
                profile_id: profile.id.clone(),
                profile_path: profile.path.clone(),
                description: format!(
                    "Planning only: would assign profile {} ({}) to colord device {}; \
                     colord is not driven by this module",
                    profile.id, profile.path, colord_device_id
                ),
                colord_device_id,
            });
        }
    }
    Ok(ColorPlan { steps })
}

fn check_assigned_profile(profile: &IccProfileInput, refusals: &mut Vec<ColorRefusal>) {
    let path = &profile.path;
    if path.is_empty()
        || path.len() > MAX_PROFILE_PATH_LEN
        || path.chars().any(|c| c.is_control())
        || path == "/"
    {
        refusals.push(ColorRefusal::ProfilePathInvalid {
            profile_id: profile.id.clone(),
            path: path.clone(),
        });
    } else if !path.starts_with('/') {
        refusals.push(ColorRefusal::ProfilePathNotAbsolute {
            profile_id: profile.id.clone(),
            path: path.clone(),
        });
    } else if path.split('/').any(|component| component == "..") {
        refusals.push(ColorRefusal::ProfilePathHasParentComponent {
            profile_id: profile.id.clone(),
            path: path.clone(),
        });
    }
    if profile.size_bytes == 0 || profile.size_bytes > MAX_ICC_PROFILE_BYTES {
        refusals.push(ColorRefusal::ProfileSizeOutOfRange {
            profile_id: profile.id.clone(),
            size_bytes: profile.size_bytes,
        });
    }
    if !profile.valid_header {
        refusals.push(ColorRefusal::InvalidProfileHeader {
            profile_id: profile.id.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn member(id: &str, gib: u64, media: MemberMedia) -> PoolMember {
        PoolMember {
            id: id.into(),
            size_bytes: gib * GIB,
            media,
            is_system: false,
            is_boot: false,
            has_data: false,
        }
    }

    fn pool_request(members: Vec<PoolMember>, resiliency: PoolResiliency) -> PoolPlanRequest {
        PoolPlanRequest {
            members,
            resiliency,
            acknowledge_data_erasure: false,
        }
    }

    #[test]
    fn slugs_round_trip() {
        for media in [
            MemberMedia::Hdd,
            MemberMedia::Ssd,
            MemberMedia::Nvme,
            MemberMedia::Unknown,
        ] {
            assert_eq!(MemberMedia::from_slug(media.slug()), Some(media));
        }
        for resiliency in [
            PoolResiliency::Simple,
            PoolResiliency::Mirror,
            PoolResiliency::Parity,
        ] {
            assert_eq!(
                PoolResiliency::from_slug(resiliency.slug()),
                Some(resiliency)
            );
        }
        assert_eq!(MemberMedia::from_slug("tape"), None);
        assert_eq!(PoolResiliency::from_slug("raidz"), None);
        assert!(MemberMedia::Nvme.is_flash());
        assert!(!MemberMedia::Hdd.is_flash());
    }

    #[test]
    fn simple_pool_capacity_is_the_sum() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 50, MemberMedia::Ssd),
            ],
            PoolResiliency::Simple,
        ))
        .unwrap();
        assert_eq!(plan.raw_bytes, 150 * GIB);
        assert_eq!(plan.usable_bytes, 150 * GIB);
        assert_eq!(plan.wasted_bytes, 0);
        assert_eq!(plan.fault_tolerance, 0);
        assert_eq!(plan.member_ids, vec!["a".to_string(), "b".to_string()]);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn mirror_capacity_uses_smallest_member_pairs() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Hdd),
                member("b", 100, MemberMedia::Hdd),
                member("c", 50, MemberMedia::Hdd),
                member("d", 50, MemberMedia::Hdd),
            ],
            PoolResiliency::Mirror,
        ))
        .unwrap();
        // Conservative rule: 50 GiB smallest x 2 pairs.
        assert_eq!(plan.usable_bytes, 100 * GIB);
        assert_eq!(plan.raw_bytes, 300 * GIB);
        assert_eq!(plan.wasted_bytes, 200 * GIB);
        assert_eq!(plan.fault_tolerance, 1);
        assert!(plan
            .warnings
            .iter()
            .any(|w| matches!(w, PoolWarning::UnevenMemberSizes { .. })));
    }

    #[test]
    fn parity_capacity_is_n_minus_one_smallest() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 100, MemberMedia::Ssd),
                member("c", 100, MemberMedia::Ssd),
            ],
            PoolResiliency::Parity,
        ))
        .unwrap();
        assert_eq!(plan.usable_bytes, 200 * GIB);
        assert_eq!(plan.wasted_bytes, 100 * GIB);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn minimum_members_per_resiliency() {
        for (resiliency, have) in [
            (PoolResiliency::Simple, 0),
            (PoolResiliency::Mirror, 1),
            (PoolResiliency::Parity, 2),
        ] {
            let members: Vec<PoolMember> = (0..have)
                .map(|i| member(&format!("d{i}"), 10, MemberMedia::Ssd))
                .collect();
            let refusals = plan_storage_pool(&pool_request(members, resiliency)).unwrap_err();
            assert!(refusals.iter().any(|r| matches!(
                r,
                PoolRefusal::TooFewMembers { need, .. } if *need == resiliency.min_members()
            )));
        }
    }

    #[test]
    fn system_boot_duplicate_zero_and_invalid_members_refused_together() {
        let mut system = member("sys", 100, MemberMedia::Nvme);
        system.is_system = true;
        system.is_boot = true;
        let mut zero = member("zero", 0, MemberMedia::Ssd);
        zero.size_bytes = 0;
        let refusals = plan_storage_pool(&pool_request(
            vec![
                system,
                member("dup", 10, MemberMedia::Ssd),
                member("dup", 10, MemberMedia::Ssd),
                zero,
                member("", 10, MemberMedia::Ssd),
            ],
            PoolResiliency::Simple,
        ))
        .unwrap_err();
        for expected in [
            PoolRefusal::SystemMember { id: "sys".into() },
            PoolRefusal::BootMember { id: "sys".into() },
            PoolRefusal::DuplicateMemberId { id: "dup".into() },
            PoolRefusal::ZeroSizeMember { id: "zero".into() },
            PoolRefusal::InvalidMemberId { id: "".into() },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn data_members_need_explicit_acknowledgement() {
        let mut with_data = member("old", 100, MemberMedia::Hdd);
        with_data.has_data = true;
        let members = vec![with_data, member("new", 100, MemberMedia::Hdd)];
        let refusals =
            plan_storage_pool(&pool_request(members.clone(), PoolResiliency::Mirror)).unwrap_err();
        assert!(refusals.contains(&PoolRefusal::DataErasureNotAcknowledged {
            member_ids: vec!["old".to_string()],
        }));
        let mut request = pool_request(members, PoolResiliency::Mirror);
        request.acknowledge_data_erasure = true;
        let plan = plan_storage_pool(&request).unwrap();
        assert!(plan
            .warnings
            .contains(&PoolWarning::DataErasureAcknowledged {
                member_ids: vec!["old".to_string()],
            }));
    }

    #[test]
    fn mixed_unknown_and_odd_mirror_warnings() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 100, MemberMedia::Hdd),
                member("c", 100, MemberMedia::Unknown),
            ],
            PoolResiliency::Mirror,
        ))
        .unwrap();
        assert_eq!(plan.usable_bytes, 100 * GIB);
        assert!(plan.warnings.contains(&PoolWarning::MixedMedia));
        assert!(plan.warnings.contains(&PoolWarning::UnknownMedia {
            member_ids: vec!["c".to_string()],
        }));
        assert!(plan
            .warnings
            .contains(&PoolWarning::OddMemberCountForMirror { member_count: 3 }));
    }

    #[test]
    fn pool_bounds_and_overflow_refused() {
        let many: Vec<PoolMember> = (0..=MAX_POOL_MEMBERS)
            .map(|i| member(&format!("d{i}"), 1, MemberMedia::Ssd))
            .collect();
        let refusals = plan_storage_pool(&pool_request(many, PoolResiliency::Simple)).unwrap_err();
        assert!(refusals
            .iter()
            .any(|r| matches!(r, PoolRefusal::TooManyMembers { .. })));
        let mut huge_a = member("a", 1, MemberMedia::Ssd);
        huge_a.size_bytes = u64::MAX;
        let mut huge_b = member("b", 1, MemberMedia::Ssd);
        huge_b.size_bytes = 1;
        let refusals =
            plan_storage_pool(&pool_request(vec![huge_a, huge_b], PoolResiliency::Simple))
                .unwrap_err();
        assert!(refusals.contains(&PoolRefusal::CapacityOverflow));
    }

    // ---------------------------------------------------------- optimize

    fn drive(
        mount: &str,
        filesystem: &str,
        media: MemberMedia,
        size_gib: u64,
        free_gib: u64,
    ) -> OptimizeDriveInput {
        OptimizeDriveInput {
            mount: mount.into(),
            filesystem: filesystem.into(),
            media,
            size_bytes: size_gib * GIB,
            free_bytes: free_gib * GIB,
        }
    }

    #[test]
    fn trim_allowlist_for_flash() {
        for fs in TRIM_FILESYSTEMS {
            let plan = plan_optimize(&[drive("/", fs, MemberMedia::Nvme, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim, "fs {fs}");
        }
        // Case and surrounding whitespace normalize.
        let plan = plan_optimize(&[drive("/", " EXT4 ", MemberMedia::Ssd, 100, 50)]).unwrap();
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim);
        assert_eq!(plan.steps[0].filesystem, "ext4");
    }

    #[test]
    fn flash_on_unlisted_filesystem_skips_never_defrags() {
        for fs in ["ntfs", "vfat", "exfat", "tmpfs"] {
            let plan = plan_optimize(&[drive("/mnt/x", fs, MemberMedia::Ssd, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "fs {fs}");
            assert!(plan.steps[0].reason.contains("never defragmented"));
        }
    }

    #[test]
    fn defrag_eligibility_for_hdd() {
        for fs in DEFRAG_FILESYSTEMS {
            let plan = plan_optimize(&[drive("/data", fs, MemberMedia::Hdd, 100, 50)]).unwrap();
            assert_eq!(
                plan.steps[0].kind,
                OptimizeStepKind::DefragEligible,
                "fs {fs}"
            );
            assert!(plan.steps[0].reason.contains("not measured"));
        }
        for fs in ["ext4", "btrfs", "xfs"] {
            let plan = plan_optimize(&[drive("/data", fs, MemberMedia::Hdd, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "fs {fs}");
        }
    }

    #[test]
    fn unknown_media_skips_with_reason() {
        let plan =
            plan_optimize(&[drive("/mystery", "ext4", MemberMedia::Unknown, 100, 50)]).unwrap();
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip);
        assert!(plan.steps[0].reason.contains("refusing to guess"));
        assert_eq!(plan.actionable(), 0);
    }

    #[test]
    fn steps_ordered_trim_defrag_skip_stable_within_group() {
        let plan = plan_optimize(&[
            drive("/skip1", "ext4", MemberMedia::Unknown, 100, 50),
            drive("/hdd", "ntfs", MemberMedia::Hdd, 100, 50),
            drive("/trim2", "xfs", MemberMedia::Ssd, 100, 50),
            drive("/trim1", "ext4", MemberMedia::Nvme, 100, 50),
            drive("/skip2", "ntfs", MemberMedia::Ssd, 100, 50),
        ])
        .unwrap();
        let mounts: Vec<&str> = plan.steps.iter().map(|s| s.mount.as_str()).collect();
        assert_eq!(mounts, vec!["/trim2", "/trim1", "/hdd", "/skip1", "/skip2"]);
        assert_eq!(plan.count(OptimizeStepKind::Trim), 2);
        assert_eq!(plan.count(OptimizeStepKind::DefragEligible), 1);
        assert_eq!(plan.count(OptimizeStepKind::Skip), 2);
        assert_eq!(plan.actionable(), 3);
    }

    #[test]
    fn low_free_space_warns_below_five_percent_only() {
        // 4% free warns; exactly 5% does not.
        let plan = plan_optimize(&[
            drive("/low", "ext4", MemberMedia::Ssd, 100, 4),
            drive("/edge", "ext4", MemberMedia::Ssd, 100, 5),
        ])
        .unwrap();
        let low = plan.steps.iter().find(|s| s.mount == "/low").unwrap();
        assert_eq!(low.warnings.len(), 1);
        assert!(matches!(
            low.warnings[0],
            OptimizeWarning::LowFreeSpace { .. }
        ));
        let edge = plan.steps.iter().find(|s| s.mount == "/edge").unwrap();
        assert!(edge.warnings.is_empty());
        // Warning attaches to skips too.
        let plan = plan_optimize(&[drive("/full", "ext4", MemberMedia::Unknown, 100, 1)]).unwrap();
        assert_eq!(plan.steps[0].warnings.len(), 1);
    }

    #[test]
    fn optimize_structural_refusals() {
        assert_eq!(
            plan_optimize(&[]).unwrap_err(),
            vec![OptimizeRefusal::NoDrives]
        );
        let refusals = plan_optimize(&[
            drive("/dup", "ext4", MemberMedia::Ssd, 100, 50),
            drive("/dup", "ext4", MemberMedia::Ssd, 100, 50),
            drive("", "ext4", MemberMedia::Ssd, 100, 50),
            drive("/badfs", " ", MemberMedia::Ssd, 100, 50),
            drive("/zero", "ext4", MemberMedia::Ssd, 0, 0),
            drive("/over", "ext4", MemberMedia::Ssd, 10, 11),
        ])
        .unwrap_err();
        for expected in [
            OptimizeRefusal::DuplicateMount {
                mount: "/dup".into(),
            },
            OptimizeRefusal::InvalidMount { mount: "".into() },
            OptimizeRefusal::InvalidFilesystem {
                mount: "/badfs".into(),
                filesystem: " ".into(),
            },
            OptimizeRefusal::ZeroSizeDrive {
                mount: "/zero".into(),
            },
            OptimizeRefusal::FreeExceedsSize {
                mount: "/over".into(),
                free_bytes: 11 * GIB,
                size_bytes: 10 * GIB,
            },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
        let many: Vec<OptimizeDriveInput> = (0..=MAX_OPTIMIZE_DRIVES)
            .map(|i| drive(&format!("/m{i}"), "ext4", MemberMedia::Ssd, 10, 5))
            .collect();
        assert!(plan_optimize(&many)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, OptimizeRefusal::TooManyDrives { .. })));
    }

    // ---------------------------------------------------------- color

    fn display(id: &str, name: &str) -> DisplayInput {
        DisplayInput {
            id: id.into(),
            name: name.into(),
        }
    }

    fn profile(id: &str, path: &str) -> IccProfileInput {
        IccProfileInput {
            id: id.into(),
            path: path.into(),
            size_bytes: 4096,
            valid_header: true,
        }
    }

    fn color_request() -> ColorPlanRequest {
        ColorPlanRequest {
            displays: vec![
                display("eDP-1", "Built-in Display"),
                display("DP-1", "External Monitor"),
            ],
            profiles: vec![
                profile("srgb", "/usr/share/color/icc/sRGB.icc"),
                profile("wide", "/home/user/.local/share/icc/wide.icc"),
            ],
            assignments: vec![
                ColorAssignmentInput {
                    display_id: "eDP-1".into(),
                    profile_id: "srgb".into(),
                },
                ColorAssignmentInput {
                    display_id: "DP-1".into(),
                    profile_id: "wide".into(),
                },
            ],
        }
    }

    #[test]
    fn color_plan_steps_name_colord_device_planning_only() {
        let plan = plan_color_assignments(&color_request()).unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[0].colord_device_id, "xrandr-eDP-1");
        assert_eq!(plan.steps[1].colord_device_id, "xrandr-DP-1");
        assert_eq!(plan.steps[0].profile_path, "/usr/share/color/icc/sRGB.icc");
        assert!(plan.steps[0].description.contains("Planning only"));
        assert!(plan.steps[0].description.contains("colord is not driven"));
    }

    #[test]
    fn color_unknown_and_duplicate_assignment_refused() {
        let mut request = color_request();
        request.assignments = vec![
            ColorAssignmentInput {
                display_id: "HDMI-9".into(),
                profile_id: "srgb".into(),
            },
            ColorAssignmentInput {
                display_id: "eDP-1".into(),
                profile_id: "nope".into(),
            },
            ColorAssignmentInput {
                display_id: "DP-1".into(),
                profile_id: "srgb".into(),
            },
            ColorAssignmentInput {
                display_id: "DP-1".into(),
                profile_id: "wide".into(),
            },
        ];
        let refusals = plan_color_assignments(&request).unwrap_err();
        for expected in [
            ColorRefusal::UnknownDisplayId {
                id: "HDMI-9".into(),
            },
            ColorRefusal::UnknownProfileId { id: "nope".into() },
            ColorRefusal::DuplicateDisplayAssignment {
                display_id: "DP-1".into(),
            },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn color_inventory_duplicates_and_invalid_ids_refused() {
        let mut request = color_request();
        request.displays.push(display("DP-1", "Clone"));
        request.displays.push(display("bad id!", "Broken"));
        request.displays.push(display("HDMI-1", "  "));
        request.profiles.push(profile("srgb", "/other.icc"));
        request.profiles.push(profile("", "/empty-id.icc"));
        let refusals = plan_color_assignments(&request).unwrap_err();
        for expected in [
            ColorRefusal::DuplicateDisplayId { id: "DP-1".into() },
            ColorRefusal::InvalidDisplayId {
                id: "bad id!".into(),
            },
            ColorRefusal::InvalidDisplayName {
                id: "HDMI-1".into(),
            },
            ColorRefusal::DuplicateProfileId { id: "srgb".into() },
            ColorRefusal::InvalidProfileId { id: "".into() },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn color_profile_path_rules() {
        for (path, refusal) in [
            (
                "relative/sRGB.icc",
                ColorRefusal::ProfilePathNotAbsolute {
                    profile_id: "srgb".into(),
                    path: "relative/sRGB.icc".into(),
                },
            ),
            (
                "/usr/share/../etc/sRGB.icc",
                ColorRefusal::ProfilePathHasParentComponent {
                    profile_id: "srgb".into(),
                    path: "/usr/share/../etc/sRGB.icc".into(),
                },
            ),
            (
                "/..",
                ColorRefusal::ProfilePathHasParentComponent {
                    profile_id: "srgb".into(),
                    path: "/..".into(),
                },
            ),
            (
                "/",
                ColorRefusal::ProfilePathInvalid {
                    profile_id: "srgb".into(),
                    path: "/".into(),
                },
            ),
            (
                "",
                ColorRefusal::ProfilePathInvalid {
                    profile_id: "srgb".into(),
                    path: "".into(),
                },
            ),
        ] {
            let mut request = color_request();
            request.profiles[0].path = path.into();
            request.assignments.truncate(1);
            let refusals = plan_color_assignments(&request).unwrap_err();
            assert!(refusals.contains(&refusal), "path {path:?}: {refusals:?}");
        }
        // A filename merely containing dots is not a parent
        // component.
        let mut request = color_request();
        request.profiles[0].path = "/usr/share/color/icc/my..profile.icc".into();
        request.assignments.truncate(1);
        assert!(plan_color_assignments(&request).is_ok());
    }

    #[test]
    fn color_profile_size_and_header_rules() {
        for size in [0, MAX_ICC_PROFILE_BYTES + 1] {
            let mut request = color_request();
            request.profiles[0].size_bytes = size;
            request.assignments.truncate(1);
            let refusals = plan_color_assignments(&request).unwrap_err();
            assert!(refusals.contains(&ColorRefusal::ProfileSizeOutOfRange {
                profile_id: "srgb".into(),
                size_bytes: size,
            }));
        }
        // Boundary sizes are accepted.
        for size in [1, MAX_ICC_PROFILE_BYTES] {
            let mut request = color_request();
            request.profiles[0].size_bytes = size;
            request.assignments.truncate(1);
            assert!(plan_color_assignments(&request).is_ok(), "size {size}");
        }
        let mut request = color_request();
        request.profiles[0].valid_header = false;
        request.assignments.truncate(1);
        assert!(plan_color_assignments(&request).unwrap_err().contains(
            &ColorRefusal::InvalidProfileHeader {
                profile_id: "srgb".into(),
            }
        ));
    }

    #[test]
    fn color_unassigned_profile_not_checked_and_empty_refused() {
        // A broken profile nobody assigns is inventory, not a
        // plan step, and does not block valid assignments.
        let mut request = color_request();
        let mut broken = profile("broken", "relative.icc");
        broken.size_bytes = 0;
        broken.valid_header = false;
        request.profiles.push(broken);
        assert!(plan_color_assignments(&request).is_ok());

        let mut request = color_request();
        request.assignments.clear();
        assert_eq!(
            plan_color_assignments(&request).unwrap_err(),
            vec![ColorRefusal::NoAssignments]
        );
    }

    #[test]
    fn color_bounds_refused() {
        let mut request = color_request();
        request.displays = (0..=MAX_DISPLAYS)
            .map(|i| display(&format!("DP-{i}"), "Monitor"))
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyDisplays { .. })));

        let mut request = color_request();
        request.profiles = (0..=MAX_ICC_PROFILES)
            .map(|i| profile(&format!("p{i}"), "/x.icc"))
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyProfiles { .. })));

        let mut request = color_request();
        request.assignments = (0..=MAX_COLOR_ASSIGNMENTS)
            .map(|_| ColorAssignmentInput {
                display_id: "eDP-1".into(),
                profile_id: "srgb".into(),
            })
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyAssignments { .. })));
    }

    #[test]
    fn refusal_and_warning_display_text() {
        // Display impls are the UI surface; keep them non-empty
        // and specific.
        let refusal = PoolRefusal::SystemMember { id: "sys".into() };
        assert!(refusal.to_string().contains("sys"));
        let warning = PoolWarning::DataErasureAcknowledged {
            member_ids: vec!["old".into()],
        };
        assert!(warning.to_string().contains("erased"));
        let refusal = OptimizeRefusal::NoDrives;
        assert!(!refusal.to_string().is_empty());
        let warning = OptimizeWarning::LowFreeSpace {
            free_bytes: 4 * GIB,
            size_bytes: 100 * GIB,
        };
        assert!(warning.to_string().contains("4% free"));
        let refusal = ColorRefusal::InvalidProfileHeader {
            profile_id: "srgb".into(),
        };
        assert!(refusal.to_string().contains("srgb"));
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_pool_plan_refusals_bounded_for_hostile_inventory() {
        let members: Vec<PoolMember> = (0..10_000)
            .map(|i| PoolMember {
                id: format!("disk{i}"),
                size_bytes: 1_000_000,
                media: MemberMedia::Ssd,
                is_system: true,
                is_boot: false,
                has_data: false,
            })
            .collect();
        let request = PoolPlanRequest {
            members,
            resiliency: PoolResiliency::Simple,
            acknowledge_data_erasure: true,
        };
        let refusals = plan_storage_pool(&request).unwrap_err();
        assert!(
            refusals.len() <= MAX_POOL_MEMBERS + 1,
            "{} refusals for hostile inventory",
            refusals.len()
        );
    }
}
