//! Library tools (Leap-3): duplicate detection with a keeper
//! recommendation, batch export, and contact sheets.
//!
//! Duplicates: exact copies group by a non-cryptographic FNV-1a
//! hash of the file bytes (plus equal length); near-duplicates
//! group by perceptual hashes (dHash distance, aHash distance,
//! aspect-ratio agreement). Two flat images (solid colours have
//! dHash/aHash 0 regardless of colour) only group when their
//! mean colours are also close, so a black frame and a white
//! frame are never called duplicates. The keeper is the
//! highest-resolution, then sharpest, then largest member;
//! nothing is ever deleted — groups are a report, dismissed
//! groups persist in a `.crabby-duplicates` sidecar, and batch
//! export can keep only keepers.
//!
//! Batch export writes new files only (numbered siblings on
//! collision, never an overwrite) into a `crabby-export`
//! subfolder, applying each photo's `.crabbyedit` sidecar and
//! EXIF orientation exactly like single export. Contact sheets
//! compose a labelled thumbnail grid into one image.
//!
//! Honest limits: perceptual hashes are estimates (heavy crops
//! or rotations will not group), the exact hash is FNV-1a (a
//! grouping aid, not a cryptographic identity), scans decode
//! every photo in the gallery (bounded by the gallery cap), and
//! contact-sheet labels are an ASCII bitmap font (non-ASCII
//! names show as `?` in the sheet only).

use crate::analysis::{analyze, hamming};
use crate::edit::{write_export_new, EditStack, ExportFormat};
use crate::exif::{apply_orientation, parse_orientation};
use crate::filters::{fit_dims, resize_image, Filter, Resample};
use crate::safeio;
use render::Image;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Default dHash distance for near-duplicates (the usual
/// perceptual-hash rule of thumb; see `analysis`).
pub const DEFAULT_MAX_DISTANCE: u32 = 5;
/// aHash must also agree within this distance.
pub const MAX_AHASH_DISTANCE: u32 = 12;
/// Cap on photos one scan/export touches (gallery cap is the
/// same order; this bounds decode work per action).
pub const MAX_TOOL_PHOTOS: usize = 2000;
/// Aggregate input-byte budget for one duplicate scan: the
/// per-file cap alone would let 2000 crafted 512 MiB files be
/// read and hashed in one agent/GUI action. Past the budget the
/// remaining photos are skipped and reported, never silently.
pub const MAX_SCAN_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Aggregate decoded-pixel budget for one duplicate scan
/// (analysis is per-pixel work; 2000 photos at the 100 Mpx
/// decoder cap would be 200 Gpx of it).
pub const MAX_SCAN_TOTAL_PIXELS: u64 = 2_000_000_000;
/// Aggregate written-byte budget for one batch export, so a
/// confirmed export cannot fill the disk with 2000 full-size
/// re-encodes. Past it, remaining photos fail by name.
pub const MAX_EXPORT_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Contact-sheet pixel cap: at the fixed cell size, 2000
/// entries in 2 columns would compose a ~190 Mpx (760 MB)
/// sheet. Entries past the cap are truncated from the sheet.
pub const MAX_SHEET_PIXELS: u64 = 64 * 1024 * 1024;
/// Dismissed-group signature cap (matches the sidecar parser).
pub const MAX_DISMISSED_GROUPS: usize = 10_000;

/// FNV-1a 64-bit. Grouping aid only, not cryptographic.
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Aggregate facts about one photo for duplicate grouping.
/// No pixel data is retained.
#[derive(Clone, Debug, PartialEq)]
pub struct PhotoFacts {
    /// Gallery index.
    pub index: usize,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub dhash: u64,
    pub ahash: u64,
    pub sharpness: f32,
    pub entropy_bits: f32,
    pub mean_rgb: [f32; 3],
    /// FNV-1a of the file bytes (0 when unknown, e.g. demo).
    pub exact_hash: u64,
}

impl PhotoFacts {
    pub fn from_image(
        index: usize,
        name: String,
        bytes: u64,
        exact_hash: u64,
        img: &Image,
    ) -> Self {
        let a = analyze(img);
        // Mismatched dims/pixels: analysis reports 0x0,
        // and the facts must not claim the geometry.
        let consistent = img.pixels.len() as u64 == img.width as u64 * img.height as u64;
        Self {
            index,
            name,
            width: if consistent { img.width } else { 0 },
            height: if consistent { img.height } else { 0 },
            bytes,
            dhash: a.dhash,
            ahash: a.ahash,
            sharpness: a.sharpness,
            entropy_bits: a.entropy_bits,
            mean_rgb: a.mean_rgb,
            exact_hash,
        }
    }

    pub fn pixels(&self) -> u64 {
        self.width as u64 * self.height as u64
    }

    fn aspect(&self) -> f32 {
        if self.height == 0 {
            0.0
        } else {
            self.width as f32 / self.height as f32
        }
    }

    fn is_flat(&self) -> bool {
        self.entropy_bits < 1.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateKind {
    /// Byte-identical files (same length + FNV-1a).
    Exact,
    /// Perceptually near-identical (re-encode/resize/burst).
    Near,
}

impl DuplicateKind {
    pub fn label(self) -> &'static str {
        match self {
            DuplicateKind::Exact => "exact copies",
            DuplicateKind::Near => "near-duplicates",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DuplicateGroup {
    /// Gallery indices, ascending.
    pub members: Vec<usize>,
    /// Recommended keeper (a gallery index in `members`).
    pub keeper: usize,
    pub kind: DuplicateKind,
    /// Largest pairwise dHash distance inside the group.
    pub max_distance: u32,
    /// Bytes the non-keeper members occupy.
    pub reclaimable_bytes: u64,
}

fn facts_consistent(f: &PhotoFacts) -> bool {
    f.width > 0
        && f.height > 0
        && (0.0..=1.0).contains(&f.sharpness)
        && (0.0..=8.0).contains(&f.entropy_bits)
        && f.mean_rgb.iter().all(|v| (0.0..=255.0).contains(v))
}

fn exact_match(a: &PhotoFacts, b: &PhotoFacts) -> bool {
    // Forged facts (0x0 dims, NaN stats) grouped as "exact
    // copies" with reclaimable bytes, bypassing near-match's
    // finite checks; identical bytes also imply identical
    // dimensions.
    facts_consistent(a)
        && facts_consistent(b)
        && a.width == b.width
        && a.height == b.height
        && a.bytes > 0
        && a.bytes == b.bytes
        && a.exact_hash != 0
        && a.exact_hash == b.exact_hash
        // Identical bytes imply identical derived stats.
        && a.dhash == b.dhash
        && a.ahash == b.ahash
        && a.sharpness == b.sharpness
        && a.entropy_bits == b.entropy_bits
        && a.mean_rgb == b.mean_rgb
}

fn near_match(a: &PhotoFacts, b: &PhotoFacts, max_distance: u32) -> bool {
    if hamming(a.dhash, b.dhash) > max_distance {
        return false;
    }
    if hamming(a.ahash, b.ahash) > MAX_AHASH_DISTANCE {
        return false;
    }
    // Aspect ratios must roughly agree: a 16:9 crop of a 4:3
    // photo is a different framing, not a duplicate.
    let (aa, ba) = (a.aspect(), b.aspect());
    if aa <= 0.0 || ba <= 0.0 || (aa / ba).ln().abs() > 0.06 {
        return false;
    }
    // Flat-image guard: solid colours all hash to 0, so colour
    // itself must agree before a flat frame groups with
    // anything. Either side flat: black (entropy 0) grouped
    // with a white-mean entropy-1.0 frame when the guard
    // required both.
    if a.is_flat() || b.is_flat() {
        let dist = (0..3)
            .map(|i| (a.mean_rgb[i] - b.mean_rgb[i]).powi(2))
            .sum::<f32>()
            .sqrt();
        // NaN mean colour: `dist > 24.0` is false for NaN,
        // which grouped black and white flat frames.
        if !dist.is_finite() || dist > 24.0 {
            return false;
        }
    }
    if !facts_consistent(a) || !facts_consistent(b) {
        return false;
    }
    true
}

/// Group duplicate photos (union-find over exact + near
/// matches). Only groups of 2+ return, ordered by first member.
/// Like [`find_duplicate_groups`], but an error when the
/// input exceeds the pairwise cap instead of silently
/// grouping only the first [`MAX_TOOL_PHOTOS`] facts
/// ("scanned N, 0 groups" was false past the cap).
pub fn find_duplicate_groups_checked(
    facts: &[PhotoFacts],
    max_distance: u32,
) -> Result<Vec<DuplicateGroup>, String> {
    if facts.len() > MAX_TOOL_PHOTOS {
        return Err(format!(
            "{} photos exceeds the {MAX_TOOL_PHOTOS}-photo duplicate-grouping cap",
            facts.len()
        ));
    }
    if max_distance > 64 {
        return Err(format!(
            "max_distance {max_distance} exceeds the 64-bit hash width"
        ));
    }
    let mut by_index: std::collections::HashMap<usize, &PhotoFacts> = Default::default();
    for f in facts {
        if by_index.insert(f.index, f).is_some_and(|prev| prev != f) {
            return Err(format!(
                "duplicate gallery index {} with conflicting facts",
                f.index
            ));
        }
    }
    Ok(find_duplicate_groups(facts, max_distance))
}

pub fn find_duplicate_groups(facts: &[PhotoFacts], max_distance: u32) -> Vec<DuplicateGroup> {
    // Pairwise grouping is O(n^2); bound it at the tool cap even
    // for direct callers (scan_paths already caps its input).
    let facts = &facts[..facts.len().min(MAX_TOOL_PHOTOS)];
    // A repeated gallery index is one photo, not a group
    // with itself double-counting reclaimable bytes.
    let mut seen_index = std::collections::HashSet::new();
    let deduped: Vec<PhotoFacts> = facts
        .iter()
        .filter(|f| seen_index.insert(f.index))
        .cloned()
        .collect();
    let facts = &deduped[..];
    let n = facts.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if exact_match(&facts[i], &facts[j]) || near_match(&facts[i], &facts[j], max_distance) {
                let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                if a != b {
                    parent[a] = b;
                }
            }
        }
    }
    let mut by_root: std::collections::HashMap<usize, Vec<usize>> =
        std::collections::HashMap::new();
    for i in 0..n {
        by_root.entry(find(&mut parent, i)).or_default().push(i);
    }
    let mut groups: Vec<DuplicateGroup> = by_root
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|mut members| {
            members.sort_by_key(|&i| facts[i].index);
            // Keeper: most pixels, then sharpest, then largest
            // file, then earliest in the gallery.
            let keeper_pos = *members
                .iter()
                .max_by(|&&a, &&b| {
                    facts[a]
                        .pixels()
                        .cmp(&facts[b].pixels())
                        .then_with(|| {
                            facts[a]
                                .sharpness
                                .partial_cmp(&facts[b].sharpness)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| facts[a].bytes.cmp(&facts[b].bytes))
                        .then_with(|| facts[b].index.cmp(&facts[a].index))
                })
                .unwrap();
            let all_exact = members
                .iter()
                .all(|&i| i == members[0] || exact_match(&facts[members[0]], &facts[i]));
            let mut max_d = 0;
            for &i in &members {
                for &j in &members {
                    max_d = max_d.max(hamming(facts[i].dhash, facts[j].dhash));
                }
            }
            let reclaimable = members
                .iter()
                .filter(|&&i| i != keeper_pos)
                .map(|&i| facts[i].bytes)
                .fold(0u64, u64::saturating_add);
            DuplicateGroup {
                members: members.iter().map(|&i| facts[i].index).collect(),
                keeper: facts[keeper_pos].index,
                kind: if all_exact {
                    DuplicateKind::Exact
                } else {
                    DuplicateKind::Near
                },
                max_distance: max_d,
                reclaimable_bytes: reclaimable,
            }
        })
        .collect();
    groups.sort_by_key(|g| g.members[0]);
    groups
}

/// Stable signature of a group (sorted member names) for the
/// dismissed-groups sidecar. Renaming a member un-dismisses it,
/// which is the safe direction.
pub fn group_signature(names: &[String]) -> String {
    let mut sorted: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    sorted.sort_unstable();
    sorted.dedup();
    // Length-framed: joining with "\n" made ["a\nb","c"]
    // and ["a","b\nc"] the same group, so dismissing one
    // dismissed the other. (Signatures change vs the old
    // framing: prior dismissals simply stop matching, the
    // safe direction.)
    let mut framed = Vec::new();
    for name in sorted {
        framed.extend_from_slice(&(name.len() as u64).to_le_bytes());
        framed.extend_from_slice(name.as_bytes());
    }
    format!("{:016x}", fnv1a64(&framed))
}

/// Groups the user marked "not duplicates", persisted in
/// `.crabby-duplicates` beside the photos (atomic,
/// symlink-refusing write; bounded read).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DismissedGroups {
    pub signatures: BTreeSet<String>,
}

impl DismissedGroups {
    pub fn to_text(&self) -> String {
        let mut out = String::from("# Crabby Image Viewer dismissed duplicate groups\n");
        // Forged signatures are not serialized into a
        // sidecar the strict loader would reject.
        for sig in self
            .signatures
            .iter()
            .filter(|sig| {
                sig.len() == 16
                    && sig
                        .chars()
                        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
            })
            .take(MAX_DISMISSED_GROUPS)
        {
            out.push_str(&format!("dismissed {sig}\n"));
        }
        out
    }

    pub fn from_text(text: &str) -> Self {
        if text.len() as u64 > safeio::MAX_LIBRARY_SIDECAR_BYTES {
            return Self::default();
        }
        let mut signatures = BTreeSet::new();
        for line in text.lines() {
            if let Some(sig) = line.trim().strip_prefix("dismissed ") {
                let sig = sig.trim();
                if sig.len() == 16 && sig.chars().all(|c| c.is_ascii_hexdigit()) {
                    signatures.insert(sig.to_ascii_lowercase());
                }
            }
            if signatures.len() >= MAX_DISMISSED_GROUPS {
                break;
            }
        }
        Self { signatures }
    }

    pub fn load(path: &Path) -> Self {
        Self::load_checked(path).unwrap_or_default()
    }

    /// Strict load (Leap-5): a missing file is empty, but a
    /// present-yet-corrupt/oversized/symlinked sidecar is an
    /// error the caller must surface and must not overwrite —
    /// the tolerant load turned it into "no dismissals" and
    /// the next dismissal clobbered every prior one.
    pub fn load_checked(path: &Path) -> Result<Self, String> {
        match safeio::read_text_bounded_nofollow(
            path,
            safeio::MAX_LIBRARY_SIDECAR_BYTES,
            "duplicates sidecar",
        ) {
            Ok(text) => Self::from_text_checked(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("duplicates sidecar: {e}")),
        }
    }

    /// Structural validation mirroring [`Self::to_text`]:
    /// exact header, only `dismissed <16 lowercase hex>` lines,
    /// no duplicates, within the signature cap.
    pub fn from_text_checked(text: &str) -> Result<Self, String> {
        if text.len() as u64 > safeio::MAX_LIBRARY_SIDECAR_BYTES {
            return Err("duplicates sidecar: exceeds size cap".into());
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("# Crabby Image Viewer dismissed duplicate groups") => {}
            _ => return Err("duplicates sidecar: bad header".into()),
        }
        let mut signatures = BTreeSet::new();
        for line in lines {
            let sig = line
                .strip_prefix("dismissed ")
                .ok_or("duplicates sidecar: unknown record")?;
            if sig.len() != 16
                || !sig
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
            {
                return Err("duplicates sidecar: bad signature".into());
            }
            if !signatures.insert(sig.to_string()) {
                return Err("duplicates sidecar: duplicate signature".into());
            }
            if signatures.len() > MAX_DISMISSED_GROUPS {
                return Err("duplicates sidecar: too many signatures".into());
            }
        }
        Ok(Self { signatures })
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        // Public-field signatures could serialize into a
        // sidecar the strict loader rejects (newline
        // injection, over-cap count): refuse instead of
        // reporting a save that will not load. Validate
        // the state itself, not the sanitized text:
        // to_text filters/truncates first, so forged and
        // over-cap signatures dropped silently under Ok.
        let valid = |sig: &String| {
            sig.len() == 16
                && sig
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        };
        if self.signatures.len() > MAX_DISMISSED_GROUPS || !self.signatures.iter().all(valid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "duplicates sidecar: forged or over-cap signatures; refusing to save a truncated sidecar",
            ));
        }
        let text = self.to_text();
        Self::from_text_checked(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        safeio::write_sidecar_atomic(path, &text)
    }

    /// Record a dismissal; false when the cap is reached
    /// and the dismissal did not persist (callers must not
    /// report it saved).
    pub fn dismiss(&mut self, names: &[String]) -> bool {
        // A group has at least two distinct members;
        // dismissing a non-group must not report success.
        let distinct: BTreeSet<&str> = names.iter().map(|n| n.as_str()).collect();
        if distinct.len() < 2 {
            return false;
        }
        // Forged existing signatures make save() refuse;
        // reporting this dismissal persisted would be false.
        let valid = |sig: &String| {
            sig.len() == 16
                && sig
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        };
        // Over-cap state cannot save either: reporting
        // this dismissal persisted would be false.
        if self.signatures.len() > MAX_DISMISSED_GROUPS || !self.signatures.iter().all(valid) {
            return false;
        }
        if self.signatures.len() < MAX_DISMISSED_GROUPS {
            self.signatures.insert(group_signature(names));
            true
        } else {
            self.is_dismissed(names)
        }
    }

    pub fn is_dismissed(&self, names: &[String]) -> bool {
        let distinct: BTreeSet<&str> = names.iter().map(|n| n.as_str()).collect();
        distinct.len() >= 2 && self.signatures.contains(&group_signature(names))
    }
}

/// Which photos a batch export / contact sheet includes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchScope {
    All,
    /// Duplicate keepers + every non-duplicate (needs a scan;
    /// without one this is `All`).
    Keepers,
    Favorites,
}

impl BatchScope {
    pub fn label(self) -> &'static str {
        match self {
            BatchScope::All => "All photos",
            BatchScope::Keepers => "Keepers only",
            BatchScope::Favorites => "Favorites",
        }
    }
    pub fn next(self) -> Self {
        match self {
            BatchScope::All => BatchScope::Keepers,
            BatchScope::Keepers => BatchScope::Favorites,
            BatchScope::Favorites => BatchScope::All,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BatchScope::All => "all",
            BatchScope::Keepers => "keepers",
            BatchScope::Favorites => "favorites",
        }
    }
    pub fn parse(v: &str) -> Option<Self> {
        match v {
            "all" => Some(BatchScope::All),
            "keepers" => Some(BatchScope::Keepers),
            "favorites" => Some(BatchScope::Favorites),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BatchSettings {
    pub format: ExportFormat,
    /// Long-edge cap; 0 = full size.
    pub max_dim: u32,
    pub jpeg_quality: u8,
    pub scope: BatchScope,
    /// Contact-sheet columns (2..=8).
    pub contact_cols: u32,
}

impl Default for BatchSettings {
    fn default() -> Self {
        Self {
            format: ExportFormat::Jpeg,
            max_dim: 2048,
            jpeg_quality: crate::jpeg_encode::DEFAULT_JPEG_QUALITY,
            scope: BatchScope::All,
            contact_cols: 4,
        }
    }
}

impl BatchSettings {
    pub fn clamped(mut self) -> Self {
        self.max_dim = self.max_dim.min(65_536);
        self.jpeg_quality = self.jpeg_quality.clamp(1, 100);
        self.contact_cols = self.contact_cols.clamp(2, 8);
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchReport {
    pub written: Vec<PathBuf>,
    pub failures: Vec<String>,
}

impl BatchReport {
    pub fn summary(&self) -> String {
        format!(
            "{} written, {} failed",
            self.written.len(),
            self.failures.len()
        )
    }
}

/// Filter named by an edit sidecar's `filter <label>` line
/// (labels as the Edit panel writes them).
pub fn filter_from_label(label: &str) -> Filter {
    // Internal whitespace is not significant: the sidecar
    // parser validates the whitespace-joined label, so
    // "Gaussian  Blur" must resolve here too instead of
    // making the photo editable-but-unexportable.
    let normalized = label.split_whitespace().collect::<Vec<_>>().join(" ");
    match normalized.as_str() {
        "Blur" | "Gaussian Blur" => Filter::GaussianBlur { sigma: 2.0 },
        "Sharpen" => Filter::Sharpen {
            amount: 1.2,
            sigma: 1.0,
        },
        "Edge" | "Edge Detect" => Filter::EdgeDetect,
        "Emboss" => Filter::Emboss,
        "Median" | "Median (denoise)" => Filter::Median3,
        "Pixelate" => Filter::Pixelate { block: 12 },
        "Posterize" => Filter::Posterize { levels: 5 },
        "Invert" => Filter::Invert,
        _ => Filter::None,
    }
}

/// Decode a photo for export/scan: bounded read, ICC→sRGB via
/// `decode_still`, EXIF orientation, then the non-destructive
/// `.crabbyedit` sidecar + filter when present. The original
/// file is never modified.
pub fn load_for_export(path: &Path) -> Result<Image, String> {
    let data = safeio::read_bounded(path, safeio::MAX_IMAGE_BYTES, "image file")
        .map_err(|e| format!("{}: {e}", safeio::display_sanitized(path)))?;
    let img = crate::decode_still(&data)
        .map_err(|e| format!("{}: {e}", safeio::display_sanitized(path)))?;
    let img = match parse_orientation(&data) {
        Some(o) if o != 1 => apply_orientation(img, o),
        _ => img,
    };
    // OsString append, not display(): a non-UTF8 filename
    // lossy-mangled to a different sidecar path, silently
    // exporting unedited (or with another file's edit).
    let sidecar = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".crabbyedit");
        PathBuf::from(os)
    };
    match safeio::read_text_bounded_nofollow(
        &sidecar,
        safeio::MAX_EDIT_SIDECAR_BYTES,
        "edit sidecar",
    ) {
        Ok(text) => {
            // A present-but-corrupt sidecar must fail this
            // photo by name: silently exporting the unedited
            // original would claim an edit that never applied.
            let stack = EditStack::from_sidecar(&text).ok_or_else(|| {
                format!(
                    "{}: edit sidecar is corrupt/unsupported",
                    safeio::display_sanitized(path)
                )
            })?;
            let filter = match crate::edit::sidecar_filter_label(&text) {
                None => Filter::None,
                Some(label) => {
                    let filter = filter_from_label(label);
                    if filter.is_none()
                        && label.split_whitespace().collect::<Vec<_>>().join(" ") != "None"
                    {
                        return Err(format!(
                            "{}: edit sidecar names unknown filter {label:?}",
                            safeio::display_sanitized(path)
                        ));
                    }
                    filter
                }
            };
            let edited = stack.render(&img);
            Ok(crate::filters::apply_filter(&edited, filter))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(img),
        Err(e) => Err(format!(
            "{}: edit sidecar unreadable: {e}",
            safeio::display_sanitized(path)
        )),
    }
}

/// Facts for one file (decode + hash of the raw bytes).
pub fn facts_for_path(index: usize, path: &Path) -> Result<PhotoFacts, String> {
    let data = safeio::read_bounded(path, safeio::MAX_IMAGE_BYTES, "image file")
        .map_err(|e| format!("{}: {e}", safeio::display_sanitized(path)))?;
    let img = crate::decode_still(&data)
        .map_err(|e| format!("{}: {e}", safeio::display_sanitized(path)))?;
    let img = match parse_orientation(&data) {
        Some(o) if o != 1 => apply_orientation(img, o),
        _ => img,
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(PhotoFacts::from_image(
        index,
        name,
        data.len() as u64,
        fnv1a64(&data),
        &img,
    ))
}

/// Result of scanning a gallery for duplicates.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DuplicateScan {
    pub facts: Vec<PhotoFacts>,
    pub groups: Vec<DuplicateGroup>,
    /// Per-file decode failures, named (never silently dropped).
    pub failures: Vec<String>,
}

impl DuplicateScan {
    /// Groups that agree with the scan's facts: at least
    /// two distinct members, keeper among them, every
    /// member backed by a fact, and no member claimed by
    /// an earlier group. Forged/duplicate/overlapping
    /// groups double-counted reclaimable bytes and named
    /// non-keepers no scan produced.
    fn valid_groups(&self) -> Vec<&DuplicateGroup> {
        // Grouping caps at MAX_TOOL_PHOTOS; a forged scan
        // past the cap validated pairwise (quadratic)
        // and counted groups no scan could produce.
        if self.facts.len() > MAX_TOOL_PHOTOS {
            return Vec::new();
        }
        let backed: std::collections::HashMap<usize, &PhotoFacts> =
            self.facts.iter().map(|f| (f.index, f)).collect();
        let mut claimed: std::collections::HashSet<usize> = Default::default();
        let mut out = Vec::new();
        for group in &self.groups {
            if group.members.len() > MAX_TOOL_PHOTOS {
                continue;
            }
            let distinct: std::collections::HashSet<usize> =
                group.members.iter().copied().collect();
            if distinct.len() < 2
                || distinct.len() != group.members.len()
                || !distinct.contains(&group.keeper)
                || !distinct.iter().all(|m| backed.contains_key(m))
                || distinct.iter().any(|m| claimed.contains(m))
            {
                continue;
            }
            // Fact-backed is not enough: a forged group of
            // provably-unrelated photos (opposite hashes,
            // different dims) still counted reclaimable
            // bytes. The members must actually connect by
            // exact/near matches at the claimed distance,
            // and an Exact claim must be exact throughout.
            let members: Vec<&PhotoFacts> = group.members.iter().map(|m| backed[m]).collect();
            if group.kind == DuplicateKind::Exact
                && !members[1..].iter().all(|f| exact_match(members[0], f))
            {
                continue;
            }
            // max_distance is the largest pairwise hash
            // distance: past 64 it is impossible, not a
            // threshold to clamp. Keeper must be the
            // recommended one (most pixels, sharpest,
            // largest, earliest); a forged keeper marked
            // the best photo reclaimable.
            // A Near claim past the product's scan cap
            // (the agent clamps distance to 20) cannot
            // certify itself: the claimed distance doubled
            // as the near-match threshold below, so two
            // opposite-hash photos forged at distance 64
            // counted reclaimable bytes.
            if group.max_distance > 64
                || (group.kind == DuplicateKind::Near && group.max_distance > 20)
            {
                continue;
            }
            let recommended = members
                .iter()
                .max_by(|a, b| {
                    a.pixels()
                        .cmp(&b.pixels())
                        .then_with(|| {
                            a.sharpness
                                .partial_cmp(&b.sharpness)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| a.bytes.cmp(&b.bytes))
                        .then_with(|| b.index.cmp(&a.index))
                })
                .map(|f| f.index);
            if recommended != Some(group.keeper) {
                continue;
            }
            // Claimed distance must match the facts too.
            let actual_max = members
                .iter()
                .flat_map(|a| members.iter().map(move |b| hamming(a.dhash, b.dhash)))
                .max()
                .unwrap_or(0);
            if actual_max != group.max_distance {
                continue;
            }
            let threshold = group.max_distance;
            let mut reached = vec![false; members.len()];
            reached[0] = true;
            let mut frontier = vec![0usize];
            while let Some(i) = frontier.pop() {
                for j in 0..members.len() {
                    if !reached[j]
                        && (exact_match(members[i], members[j])
                            || near_match(members[i], members[j], threshold))
                    {
                        reached[j] = true;
                        frontier.push(j);
                    }
                }
            }
            if !reached.iter().all(|r| *r) {
                continue;
            }
            claimed.extend(distinct);
            out.push(group);
        }
        out
    }

    pub fn reclaimable_bytes(&self) -> u64 {
        // Recompute from facts: a forged group total
        // (u64::MAX) was reported as reclaimable space.
        let bytes: std::collections::HashMap<usize, u64> =
            self.facts.iter().map(|f| (f.index, f.bytes)).collect();
        self.valid_groups()
            .iter()
            .flat_map(|g| g.members.iter().filter(move |m| **m != g.keeper))
            .filter_map(|m| bytes.get(m))
            .fold(0u64, |acc, b| acc.saturating_add(*b))
    }
    /// Gallery indices that are non-keeper duplicate members.
    pub fn non_keepers(&self) -> BTreeSet<usize> {
        self.valid_groups()
            .iter()
            .flat_map(|g| g.members.iter().copied().filter(|m| *m != g.keeper))
            .collect()
    }
}

pub fn scan_paths(paths: &[PathBuf], max_distance: u32) -> DuplicateScan {
    let mut scan = DuplicateScan::default();
    if paths.len() > MAX_TOOL_PHOTOS {
        scan.failures.push(format!(
            "scan cap: {} photo(s) skipped ({} per scan max)",
            paths.len() - MAX_TOOL_PHOTOS,
            MAX_TOOL_PHOTOS
        ));
    }
    let total = paths.len().min(MAX_TOOL_PHOTOS);
    let (mut bytes_seen, mut pixels_seen) = (0u64, 0u64);
    // Same-inode aliases (hardlink/symlink to a photo
    // already scanned) are one file, not a reclaimable
    // copy: deleting the alias frees nothing.
    let mut seen_files: std::collections::HashSet<(u64, u64)> = Default::default();
    for (index, path) in paths.iter().take(MAX_TOOL_PHOTOS).enumerate() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::metadata(path) {
                if !seen_files.insert((meta.dev(), meta.ino())) {
                    scan.failures.push(format!(
                        "{}: same file as an earlier gallery entry (alias skipped)",
                        safeio::display_sanitized(path)
                    ));
                    continue;
                }
            }
        }
        // Pre-check the aggregate byte budget from metadata so
        // an over-budget file is not even read; the pixel budget
        // is checked on the decoded facts (one photo of overshoot
        // at most, itself decoder-capped).
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if bytes_seen.saturating_add(size) > MAX_SCAN_TOTAL_BYTES
            || pixels_seen > MAX_SCAN_TOTAL_PIXELS
        {
            scan.failures.push(format!(
                "scan budget exceeded: {} photo(s) skipped (aggregate {} GiB / {} Gpx cap)",
                total - index,
                MAX_SCAN_TOTAL_BYTES / (1024 * 1024 * 1024),
                MAX_SCAN_TOTAL_PIXELS / 1_000_000_000
            ));
            break;
        }
        match facts_for_path(index, path) {
            Ok(f) => {
                bytes_seen = bytes_seen.saturating_add(size.max(f.bytes));
                pixels_seen = pixels_seen.saturating_add(f.pixels());
                scan.facts.push(f);
            }
            Err(e) => {
                // Charge the attempted bytes: the budget only
                // counted successes, so a gallery of 512 MiB
                // undecodable files was read whole, file after
                // file, and the aggregate cap never tripped.
                bytes_seen = bytes_seen.saturating_add(size);
                scan.failures.push(e);
            }
        }
    }
    scan.groups = find_duplicate_groups(&scan.facts, max_distance);
    scan
}

/// The `crabby-export` subfolder of `base`, created if needed.
/// A planted symlink at that name is refused, never followed.
pub fn ensure_export_dir(base: &Path) -> std::io::Result<PathBuf> {
    let dir = base.join("crabby-export");
    let verify = |dir: &Path| -> std::io::Result<PathBuf> {
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "refusing export folder {} (not a real directory)",
                    safeio::display_sanitized(dir)
                ),
            ));
        }
        Ok(dir.to_path_buf())
    };
    // create_dir (not _all) so a symlink planted between the
    // check and the create surfaces as AlreadyExists and is
    // then refused by verify, never followed.
    match std::fs::create_dir(&dir) {
        Ok(()) => verify(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => verify(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Base itself is missing (demo/CLI path): create the
            // chain, then verify the final component is real.
            std::fs::create_dir_all(&dir)?;
            verify(&dir)
        }
        Err(e) => Err(e),
    }
}

/// Failure-list name: filesystem-controlled, so no
/// control/bidi injection into reports/logs.
fn display_name(name: &str) -> String {
    name.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
                        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                )
        })
        .take(256)
        .collect()
}

fn sanitize_stem(name: &str) -> String {
    let stem = Path::new(name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "photo".into());
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('-').to_string();
    if cleaned.is_empty() {
        "photo".into()
    } else {
        // Byte cap, not char cap: 80 four-byte chars plus
        // suffix/extension exceeded the 255-byte component
        // limit and the export failed ENAMETOOLONG.
        let mut out = String::new();
        for c in cleaned.chars() {
            if out.len() + c.len_utf8() > 180 {
                break;
            }
            out.push(c);
        }
        out
    }
}

/// Batch-export already-decoded `(name, image)` entries into
/// `out_dir`: resize to the long-edge cap (never upscale),
/// encode, write new-only. Failures are collected per file;
/// one bad photo never aborts the batch.
pub fn export_batch(
    entries: &[(String, Image)],
    out_dir: &Path,
    settings: &BatchSettings,
) -> BatchReport {
    let mut written_total = 0u64;
    export_batch_budgeted(entries, out_dir, settings, &mut written_total).0
}

fn export_batch_budgeted(
    entries: &[(String, Image)],
    out_dir: &Path,
    settings: &BatchSettings,
    written_total: &mut u64,
) -> (BatchReport, bool) {
    let mut budget_exceeded = false;
    let settings = settings.clamped();
    let mut report = BatchReport::default();
    if entries.len() > MAX_TOOL_PHOTOS {
        report.failures.push(format!(
            "export cap: {} photo(s) skipped ({} per batch max)",
            entries.len() - MAX_TOOL_PHOTOS,
            MAX_TOOL_PHOTOS
        ));
    }
    for (name, img) in entries.iter().take(MAX_TOOL_PHOTOS) {
        let resized = if settings.max_dim > 0
            && (img.width > settings.max_dim || img.height > settings.max_dim)
        {
            let (w, h) = fit_dims(
                img.width,
                img.height,
                settings.max_dim,
                settings.max_dim,
                false,
            );
            resize_image(img, w, h, Resample::Bicubic)
        } else {
            img.clone()
        };
        let bytes = settings
            .format
            .encode_with_quality(&resized, settings.jpeg_quality);
        if bytes.is_empty() {
            // Empty encode (mismatched/empty image) used to
            // write a 0-byte file counted as written.
            report.failures.push(format!(
                "{}: could not encode (empty or inconsistent image)",
                display_name(name)
            ));
            continue;
        }
        if written_total.saturating_add(bytes.len() as u64) > MAX_EXPORT_TOTAL_BYTES {
            report.failures.push(format!(
                "{}: export budget exceeded (aggregate {} GiB cap); remaining photos skipped",
                display_name(name),
                MAX_EXPORT_TOTAL_BYTES / (1024 * 1024 * 1024)
            ));
            budget_exceeded = true;
            break;
        }
        let desired = out_dir.join(format!(
            "{}-export.{}",
            sanitize_stem(name),
            settings.format.extension()
        ));
        match write_export_new(&desired, &bytes) {
            Ok(path) => {
                *written_total = written_total.saturating_add(bytes.len() as u64);
                report.written.push(path);
            }
            Err(e) => report.failures.push(format!("{}: {e}", display_name(name))),
        }
    }
    (report, budget_exceeded)
}

/// Batch-export files by path (edits/orientation applied).
/// Streams one photo at a time so a large gallery never holds
/// every decoded image in memory.
pub fn export_batch_paths(
    paths: &[PathBuf],
    out_dir: &Path,
    settings: &BatchSettings,
) -> BatchReport {
    let mut report = BatchReport::default();
    if paths.len() > MAX_TOOL_PHOTOS {
        report.failures.push(format!(
            "export cap: {} photo(s) skipped ({} per batch max)",
            paths.len() - MAX_TOOL_PHOTOS,
            MAX_TOOL_PHOTOS
        ));
    }
    let mut written_total = 0u64;
    for path in paths.iter().take(MAX_TOOL_PHOTOS) {
        match load_for_export(path) {
            Ok(img) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let (mut one, budget_exceeded) =
                    export_batch_budgeted(&[(name, img)], out_dir, settings, &mut written_total);
                report.written.append(&mut one.written);
                report.failures.append(&mut one.failures);
                if budget_exceeded {
                    // Stop: the old loop kept decoding and
                    // encoding every remaining photo after
                    // the budget message claimed they were
                    // skipped.
                    break;
                }
            }
            Err(e) => report.failures.push(e),
        }
    }
    report
}

// ---------- contact sheet ----------

/// 5x7 bitmap glyphs for the contact-sheet label font
/// (ASCII uppercase + digits + a few punctuation marks).
fn glyph(c: char) -> [u8; 7] {
    match c.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x0A, 0x04, 0x04, 0x04, 0x0A, 0x11],
        'Y' => [0x11, 0x0A, 0x04, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0, 0, 0, 0, 0, 0x0C, 0x0C],
        '-' => [0, 0, 0, 0x1F, 0, 0, 0],
        '_' => [0, 0, 0, 0, 0, 0, 0x1F],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        ' ' => [0; 7],
        _ => [0x0E, 0x11, 0x01, 0x06, 0x04, 0, 0x04], // ?
    }
}

fn draw_label(pixels: &mut [u32], sheet_w: u32, x0: u32, y0: u32, text: &str, color: u32) {
    let mut cx = x0;
    for c in text.chars() {
        let g = glyph(c);
        for (row, bits) in g.iter().enumerate() {
            for col in 0..5u32 {
                if bits & (0x10 >> col) != 0 {
                    let (x, y) = (cx + col * 2, y0 + row as u32 * 2);
                    for dy in 0..2 {
                        for dx in 0..2 {
                            let at = ((y + dy) * sheet_w + x + dx) as usize;
                            if at < pixels.len() {
                                pixels[at] = color;
                            }
                        }
                    }
                }
            }
        }
        cx += 12;
    }
}

/// Compose a contact sheet: `cols` columns of thumbnails with
/// a filename label under each, on a dark background. Cell
/// size is fixed (320x240 thumb + 28 label) so sheets print
/// predictably; empty input yields a 1x1 image.
/// How many entries a contact sheet at `cols` columns can
/// hold within the pixel cap.
pub fn contact_sheet_capacity(cols: u32) -> usize {
    let cols = cols.clamp(1, 8);
    let (cell_w, cell_h, pad, label_h) = (320u32, 240u32, 12u32, 28u32);
    let sheet_w = pad + cols * (cell_w + pad);
    let max_rows = ((MAX_SHEET_PIXELS / sheet_w as u64).saturating_sub(pad as u64)
        / (cell_h + label_h + pad) as u64)
        .max(1) as usize;
    (max_rows * cols as usize).min(MAX_TOOL_PHOTOS)
}

/// Like [`contact_sheet`], but an error when entries would
/// be silently dropped past the sheet capacity.
pub fn contact_sheet_checked(entries: &[(String, Image)], cols: u32) -> Result<Image, String> {
    // A sheet of blank labelled cells is not a successful
    // contact sheet: inconsistent/empty entry images are an
    // error on the checked path (the unchecked painter
    // still blanks them rather than panicking).
    if let Some((name, _)) = entries.iter().find(|(_, img)| {
        img.width == 0
            || img.height == 0
            || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    }) {
        return Err(format!(
            "contact-sheet entry {name:?} has no consistent image data"
        ));
    }
    let capacity = contact_sheet_capacity(cols);
    if entries.len() > capacity {
        return Err(format!(
            "{} entries exceeds the {capacity}-entry contact-sheet capacity",
            entries.len()
        ));
    }
    Ok(contact_sheet(entries, cols))
}

pub fn contact_sheet(entries: &[(String, Image)], cols: u32) -> Image {
    let cols = cols.clamp(1, 8);
    if entries.is_empty() {
        return Image::new(1, 1, vec![0xff10_1013]);
    }
    let (cell_w, cell_h, pad, label_h) = (320u32, 240u32, 12u32, 28u32);
    let sheet_w = pad + cols * (cell_w + pad);
    // Truncate entries so the composed sheet stays within the
    // pixel cap regardless of caller-supplied entry count.
    // (Checked callers use contact_sheet_checked /
    // write_contact_sheet, which refuse instead.)
    let max_entries = contact_sheet_capacity(cols);
    let entries = &entries[..entries.len().min(max_entries)];
    let rows = (entries.len() as u32).div_ceil(cols);
    let sheet_h = pad + rows * (cell_h + label_h + pad);
    let mut pixels = vec![0xff18_181c; (sheet_w * sheet_h) as usize];
    for (i, (name, img)) in entries.iter().enumerate() {
        let cx = pad + (i as u32 % cols) * (cell_w + pad);
        let cy = pad + (i as u32 / cols) * (cell_h + label_h + pad);
        // A mismatched hand-built image resizes to 0x0; paint
        // a blank cell instead of indexing the empty thumb
        // over the requested thumbnail size.
        if img.width > 0
            && img.height > 0
            && img.pixels.len() as u64 == img.width as u64 * img.height as u64
        {
            let (tw, th) = fit_dims(img.width, img.height, cell_w, cell_h, true);
            let thumb = resize_image(img, tw, th, Resample::Bicubic);
            let ox = cx + (cell_w - tw) / 2;
            let oy = cy + (cell_h - th) / 2;
            for y in 0..th {
                for x in 0..tw {
                    let px = thumb.pixel(x, y);
                    // Flatten alpha onto the sheet background.
                    let a = (px >> 24) & 0xff;
                    let blend = |c: u32, bg: u32| (c * a + bg * (255 - a)) / 255;
                    pixels[((oy + y) * sheet_w + ox + x) as usize] = 0xff00_0000
                        | (blend((px >> 16) & 0xff, 0x18) << 16)
                        | (blend((px >> 8) & 0xff, 0x18) << 8)
                        | blend(px & 0xff, 0x1c);
                }
            }
        }
        let label: String = name.chars().take(26).collect();
        draw_label(
            &mut pixels,
            sheet_w,
            cx + 2,
            cy + cell_h + 6,
            &label,
            0xffe8_e8ec,
        );
    }
    Image::new(sheet_w, sheet_h, pixels)
}

/// Write a contact sheet for `(name, image)` entries into
/// `out_dir` (new-only, numbered on collision).
pub fn write_contact_sheet(
    entries: &[(String, Image)],
    out_dir: &Path,
    settings: &BatchSettings,
) -> Result<PathBuf, String> {
    if entries.is_empty() {
        return Err("no photos for a contact sheet".into());
    }
    let settings = settings.clamped();
    // Refuse rather than silently dropping entries past
    // the sheet capacity and reporting success.
    let sheet = contact_sheet_checked(entries, settings.contact_cols)
        .map_err(|e| format!("contact sheet: {e}"))?;
    let bytes = settings
        .format
        .encode_with_quality(&sheet, settings.jpeg_quality);
    let desired = out_dir.join(format!("contact-sheet.{}", settings.format.extension()));
    write_export_new(&desired, &bytes).map_err(|e| format!("contact sheet: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scene(seed: u32, w: u32, h: u32) -> Image {
        crate::synthetic_photo(seed, w, h)
    }

    fn facts(index: usize, name: &str, img: &Image, bytes: u64, hash: u64) -> PhotoFacts {
        PhotoFacts::from_image(index, name.into(), bytes, hash, img)
    }

    #[test]
    fn exact_near_and_flat_grouping() {
        let a = scene(2, 160, 120);
        let small = resize_image(&a, 80, 60, Resample::Bicubic);
        let other = scene(4, 160, 120);
        let black = Image::new(160, 120, vec![0xff00_0000; 160 * 120]);
        let white = Image::new(160, 120, vec![0xffff_ffff; 160 * 120]);
        let near_black = Image::new(160, 120, vec![0xff05_0505; 160 * 120]);
        let list = vec![
            facts(0, "a.jpg", &a, 1000, 42),
            facts(1, "a-copy.jpg", &a, 1000, 42),     // exact
            facts(2, "a-small.jpg", &small, 400, 43), // near (resize)
            facts(3, "other.jpg", &other, 900, 44),
            facts(4, "black.jpg", &black, 100, 45),
            facts(5, "white.jpg", &white, 100, 46),
            facts(6, "near-black.jpg", &near_black, 100, 47),
        ];
        let groups = find_duplicate_groups(&list, DEFAULT_MAX_DISTANCE);
        assert_eq!(groups.len(), 2, "{groups:?}");
        assert_eq!(groups[0].members, vec![0, 1, 2]);
        // Keeper: full-size members tie on pixels; sharpness
        // decides, never the small resize.
        assert!(groups[0].keeper == 0 || groups[0].keeper == 1);
        assert_eq!(groups[0].kind, DuplicateKind::Near);
        assert!(groups[0].reclaimable_bytes >= 400);
        // Flat guard: black groups with near-black, not white.
        assert_eq!(groups[1].members, vec![4, 6]);
        // Pure exact pair is labelled exact.
        let exact = find_duplicate_groups(&list[0..2], DEFAULT_MAX_DISTANCE);
        assert_eq!(exact[0].kind, DuplicateKind::Exact);
        assert!(find_duplicate_groups(&[], 5).is_empty());
    }

    #[test]
    fn dismissed_round_trip() {
        let mut d = DismissedGroups::default();
        d.dismiss(&["b.jpg".into(), "a.jpg".into()]);
        assert!(d.is_dismissed(&["a.jpg".into(), "b.jpg".into()]));
        assert!(!d.is_dismissed(&["a.jpg".into()]));
        let back = DismissedGroups::from_text(&d.to_text());
        assert_eq!(back, d);
        assert_eq!(
            DismissedGroups::from_text("dismissed nope\ndismissed 0123456789abcdef\n")
                .signatures
                .len(),
            1
        );
        // Strict load rejects what the tolerant one skips.
        for bad in [
            "dismissed 0123456789abcdef\n",
            "# Crabby Image Viewer dismissed duplicate groups\ndismissed nope\n",
            "# Crabby Image Viewer dismissed duplicate groups\ndismissed 0123456789ABCDEF\n",
            "# Crabby Image Viewer dismissed duplicate groups\ndismissed 0123456789abcdef\ndismissed 0123456789abcdef\n",
            "# Crabby Image Viewer dismissed duplicate groups\n\n",
            "",
        ] {
            assert!(DismissedGroups::from_text_checked(bad).is_err(), "{bad:?}");
        }
        assert_eq!(DismissedGroups::from_text_checked(&d.to_text()).unwrap(), d);
    }

    #[test]
    fn batch_export_and_contact_sheet_write_new_only() {
        let dir = std::env::temp_dir().join(format!("crabby-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let entries = vec![
            ("one.jpg".to_string(), scene(1, 200, 150)),
            ("two.jpg".to_string(), scene(3, 200, 150)),
        ];
        let settings = BatchSettings {
            format: ExportFormat::Png,
            max_dim: 100,
            ..BatchSettings::default()
        };
        let report = export_batch(&entries, &dir, &settings);
        assert_eq!(report.written.len(), 2);
        assert!(report.failures.is_empty());
        let img = crate::decode_still(&std::fs::read(&report.written[0]).unwrap()).unwrap();
        assert_eq!(img.width, 100);
        // Re-export never overwrites: numbered siblings appear.
        let again = export_batch(&entries, &dir, &settings);
        assert_eq!(again.written.len(), 2);
        assert_ne!(again.written[0], report.written[0]);
        let sheet = write_contact_sheet(&entries, &dir, &settings).unwrap();
        let sheet_img = crate::decode_still(&std::fs::read(&sheet).unwrap()).unwrap();
        assert_eq!(sheet_img.width, 12 + 4 * 332);
        assert!(write_contact_sheet(&[], &dir, &settings).is_err());
        // Export dir refuses a planted symlink.
        #[cfg(unix)]
        {
            let base = dir.join("base");
            std::fs::create_dir_all(&base).unwrap();
            std::os::unix::fs::symlink(&dir, base.join("crabby-export")).unwrap();
            assert!(ensure_export_dir(&base).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn contact_sheet_pixel_cap_truncates_entries() {
        // 2000 entries at 2 columns would be ~190 Mpx uncapped.
        let entries: Vec<(String, Image)> = (0..2000)
            .map(|i| (format!("p{i}.jpg"), Image::new(4, 4, vec![0xff00_0000; 16])))
            .collect();
        let sheet = contact_sheet(&entries, 2);
        assert!(
            sheet.width as u64 * sheet.height as u64 <= MAX_SHEET_PIXELS,
            "{}x{}",
            sheet.width,
            sheet.height
        );
        // Small sheets are untouched.
        let small = contact_sheet(&entries[..4], 2);
        assert_eq!(small.height, 12 + 2 * 280);
    }

    #[test]
    fn grouping_and_dismissed_caps() {
        let img = scene(1, 32, 24);
        let many: Vec<PhotoFacts> = (0..(MAX_TOOL_PHOTOS + 50))
            .map(|i| facts(i, "a.jpg", &img, 100, 7))
            .collect();
        let groups = find_duplicate_groups(&many, DEFAULT_MAX_DISTANCE);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].members.len(), MAX_TOOL_PHOTOS);
        let mut d = DismissedGroups::default();
        for i in 0..(MAX_DISMISSED_GROUPS + 5) {
            d.dismiss(&[format!("p{i}.jpg"), format!("q{i}.jpg")]);
        }
        assert_eq!(d.signatures.len(), MAX_DISMISSED_GROUPS);
        // Serialized form stays within the sidecar load cap.
        assert!(d.to_text().len() as u64 <= safeio::MAX_LIBRARY_SIDECAR_BYTES);
    }
}
