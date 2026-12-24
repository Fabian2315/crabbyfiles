//! Disk-space preflight for verified installs.
//!
//! Before this module the store would happily download a
//! signature-verified artifact of up to [`crate::MAX_ARTIFACT_BYTES`]
//! and only discover a full disk when staging (or the install copy)
//! failed mid-write, leaving the user with a generic I/O error after
//! the whole transfer. The check here runs *before* any download and
//! again before staging/installing, and refuses with exact numbers.
//!
//! Peak-space model (honest, conservative): the staged artifact and
//! the installed copy coexist until `install_staged` discards the
//! stage, and both writes go through a sibling temp file, so at peak
//! the destination volume holds two full copies of the artifact.
//! The previous version is kept in its own versioned directory (it
//! is the rollback target), so nothing is credited back for it. A
//! delta download shrinks the transfer, not the peak: the
//! reconstructed target is still staged and installed in full.
//! Stage and install roots may be on different volumes; each root
//! is checked against its own volume for the copy it will hold
//! (staging: one copy, install: one additional copy), and the
//! pre-download check requires the full peak on the stage volume
//! because that is where both copies land in the shipped layout
//! (`<home>/stage` + `<home>/install`).
//!
//! Free space is probed from the OS, never guessed: `statvfs(2)`
//! `f_bavail` on Linux and macOS (Darwin's leading `statvfs`
//! fields match the layout read here, same stance as
//! crabby-core volumes; not yet run on a real Mac, owed),
//! `GetDiskFreeSpaceExW` (quota-aware free-available) on
//! Windows. Other platforms return `None` and the verdict is
//! [`SpaceVerdict::Unknown`]:
//! the plan says so, and the install proceeds — a write failure
//! still surfaces as an honest I/O error — rather than blocking
//! every install on a platform with no probe yet. A *known*
//! shortfall always blocks.

use std::path::Path;

use crate::{format_bytes, DeltaEntry, ManifestEntry};

/// Slack for markers, directory entries and filesystem metadata on
/// top of the artifact copies themselves.
pub const SPACE_MARGIN_BYTES: u64 = 1024 * 1024;

/// What one verified install will need on disk at peak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceRequirement {
    /// Bytes transferred (delta size when a delta applies).
    pub download_bytes: u64,
    /// Full artifact size from the signed manifest.
    pub artifact_bytes: u64,
    /// Peak extra bytes on the destination volume: staged copy +
    /// installed copy + [`SPACE_MARGIN_BYTES`].
    pub peak_bytes: u64,
}

impl SpaceRequirement {
    pub fn for_entry(entry: &ManifestEntry, delta: Option<&DeltaEntry>) -> Self {
        let artifact = entry.size_bytes;
        Self {
            download_bytes: delta.map(|d| d.size_bytes).unwrap_or(artifact),
            artifact_bytes: artifact,
            peak_bytes: artifact
                .saturating_mul(2)
                .saturating_add(SPACE_MARGIN_BYTES),
        }
    }

    /// Extra bytes one more copy needs (staging alone, or the
    /// install copy while the staged copy still exists).
    pub fn single_copy_bytes(&self) -> u64 {
        self.artifact_bytes.saturating_add(SPACE_MARGIN_BYTES)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceVerdict {
    Enough {
        needed: u64,
        available: u64,
    },
    Insufficient {
        needed: u64,
        available: u64,
        shortfall: u64,
    },
    /// Free space could not be probed on this platform/path.
    /// Never presented as "enough".
    Unknown {
        needed: u64,
    },
}

impl SpaceVerdict {
    pub fn blocks(self) -> bool {
        matches!(self, SpaceVerdict::Insufficient { .. })
    }

    pub fn needed(self) -> u64 {
        match self {
            SpaceVerdict::Enough { needed, .. }
            | SpaceVerdict::Insufficient { needed, .. }
            | SpaceVerdict::Unknown { needed } => needed,
        }
    }

    /// One-line, numbers-first detail for plans and status lines.
    pub fn detail(self) -> String {
        match self {
            SpaceVerdict::Enough { needed, available } => format!(
                "Needs {} at peak (staged + installed copies); {} free.",
                format_bytes(needed),
                format_bytes(available)
            ),
            SpaceVerdict::Insufficient {
                needed,
                available,
                shortfall,
            } => format!(
                "Needs {} at peak (staged + installed) but only {} free; free at least {} more.",
                format_bytes(needed),
                format_bytes(available),
                format_bytes(shortfall)
            ),
            SpaceVerdict::Unknown { needed } => format!(
                "Needs {} at peak (staged + installed); free space unprobeable here, unchecked.",
                format_bytes(needed)
            ),
        }
    }
}

/// Aggregate requirement for a batch (update-all / dependency
/// resolution): peaks add, because staged+installed copies of
/// every app in the batch coexist until each install discards
/// its stage; the margin is per app, as in
/// [`SpaceRequirement::for_entry`]. Saturating throughout.
pub fn batch_requirement(requirements: &[SpaceRequirement]) -> SpaceRequirement {
    requirements.iter().fold(
        SpaceRequirement {
            download_bytes: 0,
            artifact_bytes: 0,
            peak_bytes: 0,
        },
        |acc, r| SpaceRequirement {
            download_bytes: acc.download_bytes.saturating_add(r.download_bytes),
            artifact_bytes: acc.artifact_bytes.saturating_add(r.artifact_bytes),
            peak_bytes: acc.peak_bytes.saturating_add(r.peak_bytes),
        },
    )
}

/// Batch verdict against one volume's free space.
pub fn assess_batch(
    requirements: &[SpaceRequirement],
    available_bytes: Option<u64>,
) -> SpaceVerdict {
    assess_space(batch_requirement(requirements).peak_bytes, available_bytes)
}

/// Pure verdict: exact boundary counts as enough.
pub fn assess_space(needed: u64, available: Option<u64>) -> SpaceVerdict {
    match available {
        None => SpaceVerdict::Unknown { needed },
        Some(available) if available >= needed => SpaceVerdict::Enough { needed, available },
        Some(available) => SpaceVerdict::Insufficient {
            needed,
            available,
            shortfall: needed - available,
        },
    }
}

/// Probe the volume that will hold `path` and assess `needed`.
/// `path` itself need not exist yet (stage/install roots are
/// created on demand): the nearest existing ancestor is probed.
pub fn check_space_for(path: &Path, needed: u64) -> SpaceVerdict {
    assess_space(needed, available_space_bytes(path))
}

/// Free bytes available to this user on the volume holding `path`
/// (nearest existing ancestor), or `None` when the platform has
/// no probe yet or the probe fails. Never invented.
pub fn available_space_bytes(path: &Path) -> Option<u64> {
    let mut probe = path;
    loop {
        if probe.exists() {
            break;
        }
        probe = probe.parent()?;
    }
    available_space_bytes_existing(probe)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn available_space_bytes_existing(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    // glibc/musl `struct statvfs` begins with unsigned-long fields:
    // f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, f_files, ...
    // Only f_frsize/f_bavail are read; the buffer is oversized so
    // either libc's full struct fits (same approach as
    // crabby-diskmgr / crabby-shell; std has no statvfs wrapper).
    // f_bavail is the space available to unprivileged users, which
    // is the honest number for "will this write succeed".
    #[repr(C)]
    struct Statvfs {
        fields: [u64; 16],
    }
    extern "C" {
        fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
    }
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = Statvfs { fields: [0; 16] };
    if unsafe { statvfs(cpath.as_ptr(), &mut buf) } != 0 {
        return None;
    }
    let frsize = if buf.fields[1] > 0 {
        buf.fields[1]
    } else {
        buf.fields[0]
    };
    if frsize == 0 {
        return None;
    }
    Some(buf.fields[4].saturating_mul(frsize))
}

#[cfg(windows)]
fn available_space_bytes_existing(path: &Path) -> Option<u64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_available: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // free_available is quota-aware: the bytes this user may
    // actually write, matching f_bavail's role on Linux.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) } == 0 {
        return None;
    }
    Some(avail)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn available_space_bytes_existing(_path: &Path) -> Option<u64> {
    // Other platforms: no probe wired, so the verdict stays
    // honestly Unknown instead of guessing.
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Version;

    fn entry(size: u64) -> ManifestEntry {
        ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: Version::parse("0.2.0").unwrap(),
            size_bytes: size,
            sha256_hex: "a".repeat(64),
            url: "https://example.invalid/files.zip".into(),
            release_notes: String::new(),
            deltas: vec![],
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    #[test]
    fn peak_is_two_copies_plus_margin_and_delta_only_shrinks_download() {
        let e = entry(10_000_000);
        let req = SpaceRequirement::for_entry(&e, None);
        assert_eq!(req.download_bytes, 10_000_000);
        assert_eq!(req.peak_bytes, 20_000_000 + SPACE_MARGIN_BYTES);
        assert_eq!(req.single_copy_bytes(), 10_000_000 + SPACE_MARGIN_BYTES);

        let delta = DeltaEntry {
            from_version: Version::parse("0.1.3").unwrap(),
            from_sha256_hex: "b".repeat(64),
            size_bytes: 1_000_000,
            sha256_hex: "c".repeat(64),
            url: "https://example.invalid/d.crabdlt".into(),
        };
        let req = SpaceRequirement::for_entry(&e, Some(&delta));
        assert_eq!(req.download_bytes, 1_000_000);
        // Reconstructed target is staged + installed in full.
        assert_eq!(req.peak_bytes, 20_000_000 + SPACE_MARGIN_BYTES);
    }

    #[test]
    fn verdict_boundaries_and_shortfall() {
        assert_eq!(
            assess_space(100, Some(100)),
            SpaceVerdict::Enough {
                needed: 100,
                available: 100
            }
        );
        assert!(!assess_space(100, Some(100)).blocks());
        assert_eq!(
            assess_space(100, Some(99)),
            SpaceVerdict::Insufficient {
                needed: 100,
                available: 99,
                shortfall: 1
            }
        );
        assert!(assess_space(100, Some(0)).blocks());
        let unknown = assess_space(100, None);
        assert_eq!(unknown, SpaceVerdict::Unknown { needed: 100 });
        assert!(!unknown.blocks());
        assert!(unknown.detail().contains("unchecked"));
        assert!(assess_space(100, Some(99))
            .detail()
            .contains("free at least"));
    }

    #[test]
    fn huge_artifact_peak_saturates_instead_of_wrapping() {
        let req = SpaceRequirement::for_entry(&entry(u64::MAX / 2 + 1), None);
        assert_eq!(req.peak_bytes, u64::MAX);
        assert!(assess_space(req.peak_bytes, Some(u64::MAX - 1)).blocks());
    }

    #[test]
    fn probe_reads_real_volume_and_walks_to_existing_ancestor() {
        let dir = std::env::temp_dir();
        #[cfg(any(target_os = "linux", windows))]
        {
            let free = available_space_bytes(&dir).expect("temp dir volume probes");
            // Sanity only: a real probe, not a guessed constant.
            assert!(free > 0);
            // Nonexistent nested stage root probes its ancestor.
            // Free space is live: other processes write between
            // probes, so compare within a small tolerance, not
            // exact equality (CI flaked on a 4 KiB drift).
            let nested = dir.join("crabby-store-preflight-nonexistent").join("stage");
            let nested_free = available_space_bytes(&nested).expect("ancestor volume probes");
            assert!(
                nested_free.abs_diff(free) <= 64 * 1024 * 1024,
                "nested probe {nested_free} vs direct {free}"
            );
            // A tiny requirement fits; an impossible one blocks.
            assert!(!check_space_for(&dir, 1).blocks());
            assert!(check_space_for(&dir, u64::MAX).blocks());
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            assert_eq!(available_space_bytes(&dir), None);
            assert_eq!(
                check_space_for(&dir, 1),
                SpaceVerdict::Unknown { needed: 1 }
            );
        }
    }

    #[test]
    fn leap2_batch_requirement_sums_peaks_and_saturates() {
        let a = SpaceRequirement::for_entry(&entry(1_000), None);
        let b = SpaceRequirement::for_entry(&entry(2_000), None);
        let batch = batch_requirement(&[a, b]);
        assert_eq!(batch.download_bytes, 3_000);
        assert_eq!(batch.peak_bytes, a.peak_bytes + b.peak_bytes);
        assert!(assess_batch(&[a, b], Some(batch.peak_bytes)).blocks() == false);
        assert!(assess_batch(&[a, b], Some(batch.peak_bytes - 1)).blocks());
        assert!(matches!(
            assess_batch(&[a], None),
            SpaceVerdict::Unknown { .. }
        ));
        let huge = SpaceRequirement {
            download_bytes: u64::MAX,
            artifact_bytes: u64::MAX,
            peak_bytes: u64::MAX,
        };
        assert_eq!(batch_requirement(&[huge, huge]).peak_bytes, u64::MAX);
        assert_eq!(batch_requirement(&[]).peak_bytes, 0);
    }
}
