//! Settings complete-OS depth: Storage Spaces — pooled storage
//! model.
//!
//! The classic Storage Spaces applet pools physical disks and
//! carves virtual spaces out of the pool with a resiliency type
//! (simple / mirror / parity). This module is the pure model a
//! Storage Spaces page drives: pool membership, usable-capacity
//! arithmetic per resiliency, fault tolerance, health rollup,
//! and thin-provisioning overcommit warnings. It performs no
//! I/O and never touches a disk: creating a real pool is the
//! privileged helper's job, behind confirmation, and the model
//! says so in its row descriptions.

pub const MAX_DISKS: usize = 64;
pub const MAX_SPACES: usize = 64;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Smallest disk a pool accepts (1 GiB); below this the metadata
/// overhead makes pooling pointless and Windows refuses too.
pub const MIN_DISK_BYTES: u64 = 1 << 30;
/// Sanity ceiling (1 PiB): larger is corrupt, not capacity.
pub const MAX_DISK_BYTES: u64 = 1 << 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resiliency {
    /// Striped, no redundancy: full capacity, zero fault tolerance.
    Simple,
    /// Two-way mirror: half capacity, survives one disk loss.
    Mirror,
    /// Single parity: (n-1)/n capacity, survives one disk loss.
    Parity,
}

impl Resiliency {
    pub fn slug(self) -> &'static str {
        match self {
            Resiliency::Simple => "simple",
            Resiliency::Mirror => "mirror",
            Resiliency::Parity => "parity",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Resiliency::Simple => "Simple (no resiliency)",
            Resiliency::Mirror => "Two-way mirror",
            Resiliency::Parity => "Parity",
        }
    }
    pub fn from_slug(s: &str) -> Option<Resiliency> {
        match s {
            "simple" => Some(Resiliency::Simple),
            "mirror" => Some(Resiliency::Mirror),
            "parity" => Some(Resiliency::Parity),
            _ => None,
        }
    }
    /// Minimum pool disks before this resiliency can be created.
    pub fn min_disks(self) -> usize {
        match self {
            Resiliency::Simple => 1,
            Resiliency::Mirror => 2,
            Resiliency::Parity => 3,
        }
    }
    /// Disk failures the space survives without data loss.
    pub fn fault_tolerance(self) -> usize {
        match self {
            Resiliency::Simple => 0,
            Resiliency::Mirror | Resiliency::Parity => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskHealth {
    Healthy,
    Warning,
    Failed,
}

impl DiskHealth {
    pub fn slug(self) -> &'static str {
        match self {
            DiskHealth::Healthy => "healthy",
            DiskHealth::Warning => "warning",
            DiskHealth::Failed => "failed",
        }
    }
    pub fn from_slug(s: &str) -> Option<DiskHealth> {
        match s {
            "healthy" => Some(DiskHealth::Healthy),
            "warning" => Some(DiskHealth::Warning),
            "failed" => Some(DiskHealth::Failed),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolDisk {
    pub id: String,
    pub bytes: u64,
    pub health: DiskHealth,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Space {
    pub name: String,
    pub resiliency: Resiliency,
    /// Size presented to the OS. With thin provisioning this may
    /// exceed the pool's usable capacity (flagged, not hidden).
    pub provisioned_bytes: u64,
    pub thin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpacesError {
    InvalidName(String),
    DiskTooSmall { id: String, bytes: u64 },
    DuplicateDisk(String),
    DuplicateSpace(String),
    PoolFull,
    NotFound(String),
    NotEnoughDisks { resiliency: Resiliency, have: usize },
    ZeroByteSpace(String),
    ExceedsUsable { want: u64, usable: u64 },
    TextTooLong(usize),
}

impl std::fmt::Display for SpacesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpacesError::InvalidName(n) => write!(f, "invalid name: {n:?}"),
            SpacesError::DiskTooSmall { id, bytes } => {
                write!(f, "disk {id} is {bytes} bytes (min {MIN_DISK_BYTES})")
            }
            SpacesError::DuplicateDisk(id) => write!(f, "disk {id} is already in the pool"),
            SpacesError::DuplicateSpace(n) => write!(f, "space {n:?} already exists"),
            SpacesError::PoolFull => write!(f, "pool holds the maximum entries"),
            SpacesError::NotFound(n) => write!(f, "not found: {n}"),
            SpacesError::NotEnoughDisks { resiliency, have } => write!(
                f,
                "{} needs at least {} disks, pool has {have}",
                resiliency.label(),
                resiliency.min_disks()
            ),
            SpacesError::ZeroByteSpace(n) => {
                write!(f, "space {n:?} has zero provisioned bytes")
            }
            SpacesError::ExceedsUsable { want, usable } => {
                write!(f, "space of {want} bytes exceeds usable {usable} bytes")
            }
            SpacesError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for SpacesError {}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.'))
        && !name.starts_with([' ', '.'])
        && !name.ends_with(' ')
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoragePool {
    pub disks: Vec<PoolDisk>,
    pub spaces: Vec<Space>,
}

impl StoragePool {
    pub fn raw_bytes(&self) -> u64 {
        // Saturating: forged pub fields must not overflow-panic
        // or wrap into a smaller plausible capacity.
        self.disks
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.bytes))
    }

    /// Usable capacity for a new space of `resiliency`, using the
    /// smallest-disk rule real pooled layouts apply: every disk
    /// contributes at most the smallest disk's size to a stripe.
    pub fn usable_bytes(&self, resiliency: Resiliency) -> u64 {
        let n = self.disks.len() as u64;
        if n == 0 {
            return 0;
        }
        let smallest = self.disks.iter().map(|d| d.bytes).min().unwrap_or(0);
        let striped = smallest.saturating_mul(n);
        match resiliency {
            Resiliency::Simple => striped,
            Resiliency::Mirror => striped / 2,
            Resiliency::Parity => striped.saturating_mul(n - 1) / n,
        }
    }

    /// Bytes already promised to existing spaces, expressed in
    /// raw pool consumption for each space's resiliency.
    fn raw_of(&self, s: &Space) -> u64 {
        let n = self.disks.len().max(1) as u64;
        match s.resiliency {
            Resiliency::Simple => s.provisioned_bytes,
            Resiliency::Mirror => s.provisioned_bytes.saturating_mul(2),
            Resiliency::Parity => {
                if n > 1 {
                    // Round up (proof24): truncated parity
                    // under-reported raw consumption.
                    s.provisioned_bytes.saturating_mul(n).saturating_add(n - 2) / (n - 1)
                } else {
                    s.provisioned_bytes
                }
            }
        }
    }

    /// Raw capacity the smallest-disk stripe can actually
    /// back (proof24): the excess of a larger disk cannot
    /// back a mirrored/striped promise.
    fn striped_raw_bytes(&self) -> u64 {
        let n = self.disks.len() as u64;
        let smallest = self.disks.iter().map(|d| d.bytes).min().unwrap_or(0);
        smallest.saturating_mul(n)
    }

    pub fn allocated_raw_bytes(&self) -> u64 {
        self.spaces
            .iter()
            .map(|s| self.raw_of(s))
            .fold(0u64, |acc, v| acc.saturating_add(v))
    }

    /// Thin spaces promise more than the pool can back today.
    /// Honest warning surface, never silently accepted as fine.
    pub fn overcommitted(&self) -> bool {
        self.allocated_raw_bytes() > self.striped_raw_bytes()
    }

    pub fn health(&self) -> DiskHealth {
        // No disks is not a healthy pool: nothing backs any
        // space. Warning (not Failed: no disk has failed).
        if self.disks.is_empty() {
            DiskHealth::Warning
        } else if self.disks.iter().any(|d| d.health == DiskHealth::Failed) {
            DiskHealth::Failed
        } else if self.disks.iter().any(|d| d.health == DiskHealth::Warning) {
            DiskHealth::Warning
        } else {
            DiskHealth::Healthy
        }
    }

    /// A space is at risk when failed disks exceed its fault
    /// tolerance; degraded when any disk is not healthy.
    pub fn space_at_risk(&self, space: &Space) -> bool {
        // Nothing (or too little) backs the space
        // (proof22), matching health()'s empty-pool warning.
        if self.disks.len() < space.resiliency.min_disks() {
            return true;
        }
        let failed = self
            .disks
            .iter()
            .filter(|d| d.health == DiskHealth::Failed)
            .count();
        failed > space.resiliency.fault_tolerance()
    }

    pub fn add_disk(&mut self, disk: PoolDisk) -> Result<(), SpacesError> {
        if !valid_name(&disk.id) {
            return Err(SpacesError::InvalidName(disk.id));
        }
        if disk.bytes > MAX_DISK_BYTES {
            return Err(SpacesError::DiskTooSmall {
                id: disk.id,
                bytes: disk.bytes,
            });
        }
        if disk.bytes < MIN_DISK_BYTES {
            return Err(SpacesError::DiskTooSmall {
                id: disk.id,
                bytes: disk.bytes,
            });
        }
        if self.disks.iter().any(|d| d.id == disk.id) {
            return Err(SpacesError::DuplicateDisk(disk.id));
        }
        if self.disks.len() >= MAX_DISKS {
            return Err(SpacesError::PoolFull);
        }
        self.disks.push(disk);
        Ok(())
    }

    pub fn remove_disk(&mut self, id: &str) -> Result<PoolDisk, SpacesError> {
        let Some(i) = self.disks.iter().position(|d| d.id == id) else {
            return Err(SpacesError::NotFound(id.to_string()));
        };
        // Refuse to drop the pool below an existing space's
        // resiliency minimum: the space would be left with
        // fewer disks than its layout requires. (Removing a
        // disk from a pool with no spaces is always fine.)
        let remaining = self.disks.len() - 1;
        if let Some(space) = self
            .spaces
            .iter()
            .find(|s| remaining < s.resiliency.min_disks())
        {
            return Err(SpacesError::NotEnoughDisks {
                resiliency: space.resiliency,
                have: remaining,
            });
        }
        Ok(self.disks.remove(i))
    }

    pub fn add_space(&mut self, space: Space) -> Result<(), SpacesError> {
        if space.provisioned_bytes == 0 {
            return Err(SpacesError::ZeroByteSpace(space.name));
        }
        if space.provisioned_bytes > MAX_DISK_BYTES {
            return Err(SpacesError::ExceedsUsable {
                want: space.provisioned_bytes,
                usable: self.usable_bytes(space.resiliency),
            });
        }
        if !valid_name(&space.name) {
            return Err(SpacesError::InvalidName(space.name));
        }
        if self.spaces.iter().any(|s| s.name == space.name) {
            return Err(SpacesError::DuplicateSpace(space.name));
        }
        if self.spaces.len() >= MAX_SPACES {
            return Err(SpacesError::PoolFull);
        }
        if self.disks.len() < space.resiliency.min_disks() {
            return Err(SpacesError::NotEnoughDisks {
                resiliency: space.resiliency,
                have: self.disks.len(),
            });
        }
        // Fixed provisioning must fit usable capacity outright,
        // cumulatively with existing fixed spaces (proof14:
        // two individually-fitting fixed mirrors overcommitted
        // the pool while both reported success); thin may
        // overcommit but the model flags it.
        if !space.thin {
            let usable = self.usable_bytes(space.resiliency);
            // Thin promises count too (proof24): a fixed
            // space must not be created on capacity already
            // promised thin, and capacity is the striped
            // smallest-disk raw, not the raw sum.
            let promised_raw = self.allocated_raw_bytes();
            if space.provisioned_bytes > usable
                || promised_raw.saturating_add(self.raw_of(&space)) > self.striped_raw_bytes()
            {
                return Err(SpacesError::ExceedsUsable {
                    want: space.provisioned_bytes,
                    usable,
                });
            }
        }
        self.spaces.push(space);
        Ok(())
    }

    pub fn remove_space(&mut self, name: &str) -> Result<Space, SpacesError> {
        match self.spaces.iter().position(|s| s.name == name) {
            Some(i) => Ok(self.spaces.remove(i)),
            None => Err(SpacesError::NotFound(name.to_string())),
        }
    }

    pub fn to_text(&self) -> String {
        let mut lines = Vec::new();
        for d in &self.disks {
            lines.push(format!("disk.{}={}:{}", d.id, d.bytes, d.health.slug()));
        }
        for s in &self.spaces {
            lines.push(format!(
                "space.{}={}:{}:{}",
                s.name,
                s.resiliency.slug(),
                s.provisioned_bytes,
                if s.thin { "thin" } else { "fixed" }
            ));
        }
        lines.join("\n")
    }

    /// Bounded parse: oversize refused whole; corrupt lines are
    /// skipped and counted, never half-applied silently.
    pub fn from_text(text: &str) -> Result<(StoragePool, usize), SpacesError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SpacesError::TextTooLong(text.len()));
        }
        let mut pool = StoragePool::default();
        let mut skipped = 0usize;
        // Disks first so space validation sees the full pool.
        for pass in 0..2 {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let ok = (|| {
                    let (key, value) = line.split_once('=')?;
                    let (kind, name) = key.split_once('.')?;
                    match (pass, kind) {
                        (0, "disk") => {
                            let (bytes, health) = value.split_once(':')?;
                            if health.contains(':') {
                                return None;
                            }
                            pool.add_disk(PoolDisk {
                                id: name.to_string(),
                                bytes: bytes.parse().ok()?,
                                health: DiskHealth::from_slug(health)?,
                            })
                            .ok()?;
                            Some(())
                        }
                        (1, "space") => {
                            let mut it = value.split(':');
                            let resiliency = Resiliency::from_slug(it.next()?)?;
                            let provisioned_bytes = it.next()?.parse().ok()?;
                            let thin = match it.next()? {
                                "thin" => true,
                                "fixed" => false,
                                _ => return None,
                            };
                            if it.next().is_some() {
                                return None;
                            }
                            pool.add_space(Space {
                                name: name.to_string(),
                                resiliency,
                                provisioned_bytes,
                                thin,
                            })
                            .ok()?;
                            Some(())
                        }
                        _ => Some(()), // other pass / unknown kind handled below
                    }
                })();
                // Count each corrupt line once, in the pass
                // that owns its kind: disk failures in pass 0
                // (previously never counted), space/unknown
                // failures in pass 1.
                let kind = line.split(['.', '=']).next().unwrap_or("");
                match pass {
                    0 if kind == "disk" && ok.is_none() => skipped += 1,
                    1 if kind != "disk" && (ok.is_none() || kind != "space") => skipped += 1,
                    _ => {}
                }
            }
        }
        Ok((pool, skipped))
    }
}

/// Page preferences rendered as the Storage Spaces rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageSpacesSettings {
    pub pool: StoragePool,
    /// Warn before creating a thin space that overcommits.
    pub warn_overcommit: bool,
}

impl Default for StorageSpacesSettings {
    fn default() -> Self {
        StorageSpacesSettings {
            pool: StoragePool::default(),
            warn_overcommit: true,
        }
    }
}

impl StorageSpacesSettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "storage_spaces.warn_overcommit={}",
            self.warn_overcommit
        )];
        let pool = self.pool.to_text();
        if !pool.is_empty() {
            lines.push(pool);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently defaults), an invalid
    /// boolean is counted (never silently false), and pool
    /// corruption adds to the count.
    pub fn from_text_counted(text: &str) -> Result<(StorageSpacesSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "storage spaces settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = StorageSpacesSettings::default();
        let mut skipped = 0usize;
        let mut rest = Vec::new();
        let mut seen_warn = false;
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("storage_spaces.warn_overcommit", v)) => {
                    // First valid wins, duplicates counted
                    // (proof23): an appended line must not
                    // disable the overcommit warning.
                    if seen_warn {
                        skipped += 1;
                        continue;
                    }
                    match v.trim() {
                        "true" => {
                            s.warn_overcommit = true;
                            seen_warn = true;
                        }
                        "false" => {
                            s.warn_overcommit = false;
                            seen_warn = true;
                        }
                        _ => skipped += 1,
                    }
                }
                _ => rest.push(line),
            }
        }
        let (pool, pool_skipped) =
            StoragePool::from_text(&rest.join("\n")).map_err(|e| e.to_string())?;
        s.pool = pool;
        skipped += pool_skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> StorageSpacesSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(id: &str, gib: u64) -> PoolDisk {
        PoolDisk {
            id: id.into(),
            bytes: gib << 30,
            health: DiskHealth::Healthy,
        }
    }

    #[test]
    fn usable_capacity_per_resiliency() {
        let mut pool = StoragePool::default();
        for (id, gib) in [("a", 100), ("b", 100), ("c", 50)] {
            pool.add_disk(disk(id, gib)).unwrap();
        }
        // Smallest-disk stripe: 3 x 50 GiB.
        assert_eq!(pool.usable_bytes(Resiliency::Simple), 150 << 30);
        assert_eq!(pool.usable_bytes(Resiliency::Mirror), 75 << 30);
        assert_eq!(pool.usable_bytes(Resiliency::Parity), 100 << 30);
        assert_eq!(pool.raw_bytes(), 250 << 30);
    }

    #[test]
    fn creation_rules_enforced() {
        let mut pool = StoragePool::default();
        pool.add_disk(disk("a", 100)).unwrap();
        let mirror = Space {
            name: "Data".into(),
            resiliency: Resiliency::Mirror,
            provisioned_bytes: 10 << 30,
            thin: false,
        };
        assert!(matches!(
            pool.add_space(mirror.clone()),
            Err(SpacesError::NotEnoughDisks { .. })
        ));
        pool.add_disk(disk("b", 100)).unwrap();
        let too_big = Space {
            provisioned_bytes: 200 << 30,
            ..mirror.clone()
        };
        assert!(matches!(
            pool.add_space(too_big),
            Err(SpacesError::ExceedsUsable { .. })
        ));
        // Thin may overcommit, and the model flags it.
        let thin = Space {
            provisioned_bytes: 500 << 30,
            thin: true,
            ..mirror
        };
        pool.add_space(thin).unwrap();
        assert!(pool.overcommitted());
        assert!(matches!(
            pool.add_disk(disk("a", 10)),
            Err(SpacesError::DuplicateDisk(_))
        ));
        assert!(matches!(
            pool.add_disk(disk("tiny", 0)),
            Err(SpacesError::DiskTooSmall { .. })
        ));
    }

    #[test]
    fn health_and_risk_rollup() {
        let mut pool = StoragePool::default();
        pool.add_disk(disk("a", 100)).unwrap();
        pool.add_disk(PoolDisk {
            health: DiskHealth::Failed,
            ..disk("b", 100)
        })
        .unwrap();
        let simple = Space {
            name: "Scratch".into(),
            resiliency: Resiliency::Simple,
            provisioned_bytes: 10 << 30,
            thin: false,
        };
        let mirror = Space {
            name: "Data".into(),
            resiliency: Resiliency::Mirror,
            ..simple.clone()
        };
        assert_eq!(pool.health(), DiskHealth::Failed);
        assert!(pool.space_at_risk(&simple));
        assert!(!pool.space_at_risk(&mirror));
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = StorageSpacesSettings::default();
        s.pool.add_disk(disk("a", 100)).unwrap();
        s.pool.add_disk(disk("b", 100)).unwrap();
        s.pool
            .add_space(Space {
                name: "Data".into(),
                resiliency: Resiliency::Mirror,
                provisioned_bytes: 40 << 30,
                thin: false,
            })
            .unwrap();
        let text = s.to_text();
        assert_eq!(StorageSpacesSettings::from_text(&text), s);
        let (pool, skipped) =
            StoragePool::from_text("disk.a=107374182400:healthy\nbogus line\nspace.X=wat:1:thin")
                .unwrap();
        assert_eq!(pool.disks.len(), 1);
        assert_eq!(skipped, 2);
        assert!(StoragePool::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl StorageSpacesSettings {
    /// Native Settings rows. The warn-overcommit id matches the
    /// serialized text key; pool/space rows are informational
    /// (creating or deleting a space is a confirmation-gated
    /// privileged action, not a row toggle).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "storage_spaces.warn_overcommit",
                "Warn on thin overcommit",
                "Warn before creating a thin space larger than the pool can hold; stored preference",
                self.warn_overcommit,
            ),
            row_info(
                "storage_spaces.pool",
                "Storage pool",
                "Disks pooled for resilient spaces",
                format!(
                    "{} disks, {} spaces",
                    self.pool.disks.len(),
                    self.pool.spaces.len()
                ),
            ),
        ];
        for space in self.pool.spaces.iter().take(32) {
            rows.push(row_info(
                &format!("storage_spaces.space.{}", space.name),
                &space.name,
                space.resiliency.label(),
                if space.thin {
                    "Thin provisioned".into()
                } else {
                    "Fixed".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = StorageSpacesSettings::default().rows();
        assert!(rows
            .iter()
            .any(|r| r.id == "storage_spaces.warn_overcommit"));
        assert!(rows.iter().any(|r| r.id == "storage_spaces.pool"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_and_oversize() {
        let (s, skipped) =
            StorageSpacesSettings::from_text_counted("storage_spaces.warn_overcommit=banana\n")
                .unwrap();
        assert_eq!(skipped, 1);
        assert!(s.warn_overcommit, "garbage keeps default true, counted");
        assert!(
            StorageSpacesSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err()
        );
        // Extra field in a disk line is corrupt, counted.
        let (_, skipped) =
            StorageSpacesSettings::from_text_counted("disk.a=10737418240:healthy:extra\n").unwrap();
        assert_eq!(skipped, 1);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_disk_bytes_bounded_no_overflow() {
        let text = "disk.a=18446744073709551615:healthy\ndisk.b=18446744073709551615:healthy\n";
        let (pool, skipped) = StoragePool::from_text(text).unwrap();
        assert_eq!(pool.disks.len(), 0, "absurd disk bytes accepted");
        assert_eq!(skipped, 2);
        // Forged pub struct must not panic/wrap either.
        let forged = StoragePool {
            disks: vec![
                PoolDisk {
                    id: "a".into(),
                    bytes: u64::MAX,
                    health: DiskHealth::Healthy,
                },
                PoolDisk {
                    id: "b".into(),
                    bytes: u64::MAX,
                    health: DiskHealth::Healthy,
                },
            ],
            spaces: vec![],
        };
        assert_eq!(forged.raw_bytes(), u64::MAX);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_fixed_spaces_cannot_cumulatively_overcommit() {
        let mut pool = StoragePool::default();
        for id in ["a", "b"] {
            pool.add_disk(PoolDisk {
                id: id.into(),
                bytes: 100 << 30,
                health: DiskHealth::Healthy,
            })
            .unwrap();
        }
        let space = |name: &str| Space {
            name: name.into(),
            resiliency: Resiliency::Mirror,
            provisioned_bytes: 100 << 30,
            thin: false,
        };
        pool.add_space(space("One")).unwrap();
        assert!(
            matches!(
                pool.add_space(space("Two")),
                Err(SpacesError::ExceedsUsable { .. })
            ),
            "second fixed mirror overcommitted: {:?}",
            pool.spaces
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    // Same shape as the `tests` module helper (private there).
    fn disk(id: &str, gib: u64) -> PoolDisk {
        PoolDisk {
            id: id.into(),
            bytes: gib << 30,
            health: DiskHealth::Healthy,
        }
    }

    #[test]
    fn proof17_empty_pool_health_and_resiliency_floor_and_zero_space() {
        // No disks is not a healthy pool.
        assert_ne!(
            StoragePool::default().health(),
            DiskHealth::Healthy,
            "empty pool reported healthy"
        );
        // Removing disks must not drop a mirror space below
        // its resiliency minimum: 3 -> 2 is fine, 2 -> 1 is not.
        let mut pool = StoragePool::default();
        for id in ["a", "b", "c"] {
            pool.add_disk(disk(id, 100)).unwrap();
        }
        pool.add_space(Space {
            name: "Data".into(),
            resiliency: Resiliency::Mirror,
            provisioned_bytes: 10 << 30,
            thin: false,
        })
        .unwrap();
        pool.remove_disk("c").unwrap();
        assert!(
            pool.remove_disk("b").is_err(),
            "mirror left below its minimum disk count"
        );
        // A zero-byte space is not a space.
        let mut pool = StoragePool::default();
        pool.add_disk(disk("a", 100)).unwrap();
        assert!(
            pool.add_space(Space {
                name: "Empty".into(),
                resiliency: Resiliency::Simple,
                provisioned_bytes: 0,
                thin: false,
            })
            .is_err(),
            "zero-byte space accepted"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_empty_pool_space_is_at_risk() {
        let pool = StoragePool {
            disks: vec![],
            spaces: vec![Space {
                name: "Data".into(),
                resiliency: Resiliency::Mirror,
                provisioned_bytes: 10 << 30,
                thin: false,
            }],
        };
        assert!(pool.space_at_risk(&pool.spaces[0]));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_duplicate_scalar_first_wins_counted() {
        let (s, skipped) = StorageSpacesSettings::from_text_counted(
            "storage_spaces.warn_overcommit=true\nstorage_spaces.warn_overcommit=false\n",
        )
        .unwrap();
        assert!(s.warn_overcommit, "appended duplicate disabled the warning");
        assert!(skipped >= 1, "duplicate not counted");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_disk(id: &str, gib: u64) -> PoolDisk {
        PoolDisk {
            id: id.into(),
            bytes: gib << 30,
            health: DiskHealth::Healthy,
        }
    }
    #[test]
    fn proof24_overcommit_against_usable_and_thin_promises_count() {
        // Mirror usable is 1 GiB (smallest disk); a thin 50 GiB
        // mirror is overcommitted however big the other disk is.
        let mut pool = StoragePool::default();
        pool.add_disk(proof24_disk("a", 100)).unwrap();
        pool.add_disk(proof24_disk("b", 1)).unwrap();
        pool.add_space(Space {
            name: "Data".into(),
            resiliency: Resiliency::Mirror,
            provisioned_bytes: 50 << 30,
            thin: true,
        })
        .unwrap();
        assert!(
            pool.overcommitted(),
            "thin mirror beyond usable not flagged"
        );
        // A fixed space must account for existing thin promises.
        let mut pool = StoragePool::default();
        pool.add_disk(proof24_disk("a", 10)).unwrap();
        pool.add_disk(proof24_disk("b", 10)).unwrap();
        pool.add_space(Space {
            name: "Thin".into(),
            resiliency: Resiliency::Simple,
            provisioned_bytes: 20 << 30,
            thin: true,
        })
        .unwrap();
        assert!(
            pool.add_space(Space {
                name: "Fixed".into(),
                resiliency: Resiliency::Simple,
                provisioned_bytes: 20 << 30,
                thin: false,
            })
            .is_err(),
            "fixed space ignored thin promise"
        );
        // Parity raw consumption rounds up, never truncates.
        let mut pool = StoragePool::default();
        for id in ["a", "b", "c"] {
            pool.add_disk(proof24_disk(id, 10)).unwrap();
        }
        pool.spaces.push(Space {
            name: "P".into(),
            resiliency: Resiliency::Parity,
            provisioned_bytes: 100,
            thin: true,
        });
        assert_eq!(pool.allocated_raw_bytes(), 150);
        pool.spaces[0].provisioned_bytes = 101;
        assert_eq!(pool.allocated_raw_bytes(), 152, "parity raw truncated");
    }
}
