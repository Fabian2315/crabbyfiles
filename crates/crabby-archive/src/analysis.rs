//! Listing health analysis and create-archive preflight.
//!
//! Health: what a user should know before extracting — duplicate
//! destinations (including case-insensitive collisions that only
//! bite on Windows/macOS filesystems), unsafe names, link/split/
//! encrypted entries, empty files, the largest entries, and real
//! compression savings where packed sizes are known (solid 7z
//! entries without per-entry packed sizes are counted as unknown,
//! never estimated).
//!
//! Create preflight: validate a [`CreateItem`] set before any
//! bytes are written — empty set, unsafe names, exact and
//! case-insensitive duplicates, a file that is also a parent
//! directory, Windows-reserved device names and trailing
//! dot/space components (which Windows silently strips, creating
//! collisions), and total size. `create_archive` runs this same
//! preflight so the GUI report and the writer can never disagree.

use crate::{format_size, ratio_budget_refuses, CreateItem, Encryption, EntryView, LinkEscape};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListingHealth {
    pub files: usize,
    pub directories: usize,
    pub total_unpacked: u64,
    /// Sum over entries whose packed size is known.
    pub total_packed_known: u64,
    pub packed_unknown: usize,
    /// `1 - packed/unpacked` over known-packed entries only.
    pub savings_ratio: Option<f64>,
    pub empty_files: usize,
    pub encrypted: usize,
    pub links: usize,
    /// Link entries whose stored target is absolute or climbs
    /// above the destination (all links refuse extraction;
    /// these are the ones that would escape if created and
    /// written through). Internal/unknown-target links count
    /// in `links` only.
    pub escaping_links: Vec<String>,
    /// Device/fifo/socket/anti-item entries (list only).
    pub special: usize,
    pub split: usize,
    /// Names appearing more than once (exact).
    pub duplicate_names: Vec<String>,
    /// Groups of distinct spellings that denote one
    /// destination after normalization and case folding,
    /// e.g. `Docs/Readme.txt` vs `docs/README.txt`, or
    /// `./usr/bin/tool` vs `usr/bin/tool`.
    pub case_collisions: Vec<Vec<String>>,
    /// Entries extraction would refuse on name alone.
    pub unsafe_names: Vec<String>,
    /// Up to 5 largest files: (name, size), descending.
    pub largest: Vec<(String, u64)>,
    /// Entries that are themselves archives by name (`.zip`,
    /// `.tar.xz`, `.deb`, `.iso`, ...): extraction writes them
    /// as files; opening them is a separate, explicit step.
    pub nested_archives: Vec<String>,
    /// Entries the shared decompression-bomb budget refuses on
    /// ratio alone (past the 16 MiB allowance and expanding
    /// more than 100:1, packed size zero included): exactly the
    /// entries read/extract/convert refuse, judged by the same
    /// `crate::ratio_budget_refuses`, so health and extraction
    /// can never disagree about the bound.
    pub extreme_ratio: Vec<String>,
    /// Names Windows cannot extract as-is (reserved device
    /// names, trailing dot/space, illegal characters).
    pub windows_hostile: Vec<String>,
    /// A file entry that is also an ancestor of another entry
    /// (case/normalization-insensitively): extraction and
    /// conversion refuse this shape, so health must too.
    pub file_is_parent: Vec<String>,
    /// Entries whose encryption state is unknown (never
    /// silently counted as unencrypted/clean).
    pub unknown_encryption: usize,
    /// Directory entries declaring data bytes every surface
    /// would drop (extract/convert create the folder only).
    pub dirs_with_data: Vec<String>,
    /// The listing as a whole exceeds the shared extraction
    /// budget (entry count, total unpacked, or aggregate
    /// ratio over known packed sizes) even when every entry
    /// individually sits inside the ratio allowance.
    pub aggregate_over_budget: bool,
    /// Packed sizes are unknown for some entries (solid
    /// folders) and the unpacked total is past the ratio
    /// allowance, so the aggregate expansion ratio cannot
    /// be judged from the listing: not clean, never guessed.
    pub aggregate_ratio_unknown: bool,
    /// A problem list hit its retained cap: the lists are
    /// bounded examples, the verdict is unchanged, and the
    /// truncation is stated rather than silent.
    pub lists_truncated: bool,
}

impl ListingHealth {
    pub fn is_clean(&self) -> bool {
        // A default/forged health value examined nothing:
        // empty is not clean, and neither is an internally
        // inconsistent one (counts past the listing they
        // claim to describe, NaN savings, a largest entry
        // bigger than the total).
        // Checked: forged counts near usize::MAX must
        // not overflow (panic) or wrap past the caps.
        let entries = self.files.checked_add(self.directories);
        let limits = crate::extraction_limits();
        entries.is_some_and(|n| n > 0 && n <= crate::MAX_LISTED_ENTRIES)
            // Aggregate facts the totals themselves imply:
            // forged flags must not launder an over-budget
            // or extreme-ratio listing into clean.
            && self.total_unpacked <= limits.max_total_bytes
            && (self.packed_unknown > 0
                || !crate::ratio_budget_refuses(
                    self.total_unpacked,
                    Some(self.total_packed_known),
                ))
            && !(self.packed_unknown > 0
                && self.total_unpacked > limits.ratio_allowance_bytes)
            // Largest-entry names are judged too: empty
            // problem lists must not contradict them.
            // Unknown-packed accounting must describe a
            // real analyze_listing output: when every file's
            // packed size is unknown the known total is 0
            // and savings is None; savings can never exceed
            // what the known-packed bytes allow.
            && (self.packed_unknown < self.files
                || (self.total_packed_known == 0 && self.savings_ratio.is_none()))
            && self.savings_ratio.is_none_or(|r| {
                self.total_unpacked == 0
                    || r <= 1.0
                        - self.total_packed_known as f64 / self.total_unpacked as f64
                        + 1e-9
            })
            && self.largest.iter().all(|(name, _)| {
                let canonical = destination_key(name);
                !canonical.is_empty()
                    && !name.contains('\\')
                    && !name.ends_with(['/', '\\'])
                    && !unsafe_entry_name(name)
                    && !windows_hostile_name(&canonical)
                    && !looks_like_nested_archive(&canonical)
            })
            && {
                let mut folds: HashSet<String> = HashSet::new();
                self.largest
                    .iter()
                    .all(|(name, _)| folds.insert(destination_fold(name)))
            }
            && {
                let folds: HashSet<String> = self
                    .largest
                    .iter()
                    .map(|(name, _)| destination_fold(name))
                    .collect();
                folds.iter().all(|fold| {
                    let mut ancestor = fold.as_str();
                    loop {
                        match ancestor.rsplit_once('/') {
                            Some((parent, _)) => {
                                if folds.contains(parent) {
                                    break false;
                                }
                                ancestor = parent;
                            }
                            None => break true,
                        }
                    }
                })
            }
            && self.empty_files <= self.files
            // Empty-file accounting must describe the
            // largest list: positive largest entries are
            // non-empty files, zero largest entries are
            // empty files, and a top-5 ending in zero
            // means every unlisted file is empty too.
            && {
                let positive = self.largest.iter().filter(|(_, s)| *s > 0).count();
                let zero = self.largest.len() - positive;
                positive <= self.files - self.empty_files.min(self.files)
                    && zero <= self.empty_files
                    && (self.largest.len() != self.files || zero == self.empty_files)
                    && (self.largest.last().is_none_or(|(_, s)| *s > 0)
                        || self.largest.len() >= self.files
                        || self.empty_files >= zero + (self.files - self.largest.len()))
            }
            // Savings presence/lower bound: all-known
            // packed sizes with data always produce a
            // ratio, and a ratio over a known subset of
            // at least one byte cannot go below
            // 1 - total_packed_known.
            && (self.packed_unknown > 0
                || self.total_unpacked == 0
                || self.savings_ratio.is_some())
            && self
                .savings_ratio
                .is_none_or(|r| r >= 1.0 - self.total_packed_known as f64 - 1e-9)
            && self.packed_unknown <= self.files
            && entries.is_some_and(|n| {
                self.encrypted <= n
                    && self.unknown_encryption <= n
                    && self
                        .encrypted
                        .checked_add(self.unknown_encryption)
                        .is_some_and(|sum| sum <= n)
                    && self.links <= n
                    && self.special <= n
                    && self.split <= n
            })
            && self.escaping_links.len() <= self.links
            && self.largest.len() == self.files.min(5)
            // Largest are files: sizes sum within the
            // total, all-empty files total zero, and a
            // zero-size largest entry means every file
            // is empty (top-5 of a listing with data
            // cannot end in a zero while data exists
            // unless the zero entries are the empty
            // files and the rest accounts the total).
            && self
                .largest
                .iter()
                .try_fold(0u64, |acc, (_, size)| acc.checked_add(*size))
                .is_some_and(|sum| {
                    sum <= self.total_unpacked
                        // With every file listed in largest,
                        // their sizes are the total.
                        && (self.largest.len() != self.files || sum == self.total_unpacked)
                })
            && (self.empty_files < self.files || self.total_unpacked == 0)
            && self.largest.iter().all(|(_, size)| {
                *size > 0
                    || self.empty_files > 0
            })
            && (self.largest.last().is_none_or(|(_, size)| *size > 0)
                || self.largest.len() == self.files
                || self
                    .largest
                    .iter()
                    .try_fold(0u64, |acc, (_, size)| acc.checked_add(*size))
                    .is_some_and(|sum| sum == self.total_unpacked))
            && self
                .largest
                .iter()
                .all(|(_, size)| *size <= self.total_unpacked)
            // Largest is descending (ties by name), as
            // analyze_listing builds it.
            && self.largest.windows(2).all(|w| {
                w[0].1 > w[1].1 || (w[0].1 == w[1].1 && w[0].0 <= w[1].0)
            })
            && self.savings_ratio.is_none_or(|r| {
                r.is_finite()
                    && r <= 1.0
                    && self.total_unpacked > 0
                    // With every packed size known the
                    // ratio must describe the quoted
                    // totals, not an invented saving.
                    && (self.packed_unknown > 0
                        || (r - (1.0
                            - self.total_packed_known as f64
                                / self.total_unpacked as f64))
                            .abs()
                            < 1e-9)
            })
            && self.duplicate_names.is_empty()
            && self.case_collisions.is_empty()
            && self.unsafe_names.is_empty()
            && self.links == 0
            && self.special == 0
            && self.split == 0
            && self.extreme_ratio.is_empty()
            && self.windows_hostile.is_empty()
            && self.nested_archives.is_empty()
            && self.encrypted == 0
            && self.file_is_parent.is_empty()
            && self.unknown_encryption == 0
            && self.dirs_with_data.is_empty()
            && !self.aggregate_over_budget
            && !self.aggregate_ratio_unknown
            && !self.lists_truncated
    }

    /// One-line health verdict for the sidebar/status bar.
    pub fn summary(&self) -> String {
        if self.files.checked_add(self.directories) == Some(0)
            && self.total_unpacked == 0
            && self.total_packed_known == 0
            && self.packed_unknown == 0
            && self.savings_ratio.is_none()
            && self.empty_files == 0
            && self.encrypted == 0
            && self.links == 0
            && self.escaping_links.is_empty()
            && self.special == 0
            && self.split == 0
            && self.duplicate_names.is_empty()
            && self.case_collisions.is_empty()
            && self.unsafe_names.is_empty()
            && self.largest.is_empty()
            && self.nested_archives.is_empty()
            && self.extreme_ratio.is_empty()
            && self.windows_hostile.is_empty()
            && self.file_is_parent.is_empty()
            && self.unknown_encryption == 0
            && self.dirs_with_data.is_empty()
            && !self.aggregate_over_budget
            && !self.aggregate_ratio_unknown
            && !self.lists_truncated
        {
            return "Empty listing".into();
        }
        if self.is_clean() {
            if self.packed_unknown > 0 {
                // Savings over the known-packed subset is
                // not a whole-archive verdict.
                return "Clean listing (packed size unknown for some entries)".into();
            }
            return match self.savings_ratio {
                Some(r) if self.total_unpacked > 0 && r >= 0.0 => {
                    format!("Clean · {:.0}% smaller packed", r * 100.0)
                }
                Some(r) if self.total_unpacked > 0 => {
                    format!("Clean · {:.0}% larger packed", -r * 100.0)
                }
                _ => "Clean listing".into(),
            };
        }
        let mut parts = Vec::new();
        if !self.unsafe_names.is_empty() {
            parts.push(format!("{} unsafe name(s)", self.unsafe_names.len()));
        }
        if !self.duplicate_names.is_empty() {
            parts.push(format!("{} duplicate(s)", self.duplicate_names.len()));
        }
        if !self.case_collisions.is_empty() {
            parts.push(format!("{} case collision(s)", self.case_collisions.len()));
        }
        if self.links > 0 {
            parts.push(format!("{} link(s)", self.links));
        }
        if self.special > 0 {
            parts.push(format!("{} special file(s)", self.special));
        }
        if self.split > 0 {
            parts.push(format!("{} split", self.split));
        }
        if self.encrypted > 0 {
            parts.push(format!("{} password-protected", self.encrypted));
        }
        if !self.extreme_ratio.is_empty() {
            parts.push(format!("{} extreme-ratio", self.extreme_ratio.len()));
        }
        if !self.windows_hostile.is_empty() {
            parts.push(format!(
                "{} Windows-hostile name(s)",
                self.windows_hostile.len()
            ));
        }
        if !self.nested_archives.is_empty() {
            parts.push(format!("{} nested archive(s)", self.nested_archives.len()));
        }
        if !self.file_is_parent.is_empty() {
            parts.push(format!("{} file-is-parent", self.file_is_parent.len()));
        }
        if self.unknown_encryption > 0 {
            parts.push(format!("{} unknown encryption", self.unknown_encryption));
        }
        if !self.dirs_with_data.is_empty() {
            parts.push(format!(
                "{} folder(s) carrying data",
                self.dirs_with_data.len()
            ));
        }
        if self.aggregate_over_budget {
            parts.push("aggregate over extraction budget".to_string());
        }
        if self.aggregate_ratio_unknown {
            parts.push("packed size unknown (aggregate ratio unjudged)".to_string());
        }
        if self.lists_truncated {
            parts.push("problem lists truncated".to_string());
        }
        if parts.is_empty() {
            // Not clean, but no named cause: the counts
            // themselves are inconsistent (forged).
            parts.push("inconsistent listing counts".to_string());
        }
        parts.join(" · ")
    }
}

/// Name-only extraction safety, mirroring the path-slip rules:
/// absolute paths, drive letters, `..` components, backslash
/// separators smuggling traversal, and empty names are unsafe.
pub fn unsafe_entry_name(name: &str) -> bool {
    // Fullwidth separator/dot/colon spellings are path
    // spellings other toolchains normalize; judge the
    // normalized form, not only the ASCII one.
    let normalized: String = name
        .chars()
        .flat_map(|c| match c {
            '\u{ff0f}' | '\u{ff3c}' | '\u{fe68}' => "/".chars().collect::<Vec<_>>(),
            '\u{ff0e}' | '\u{fe52}' | '\u{2024}' => ".".chars().collect(),
            '\u{2025}' => "..".chars().collect(),
            '\u{ff1a}' | '\u{fe55}' => ":".chars().collect(),
            _ => vec![c],
        })
        .collect();
    let name = normalized.as_str();
    let n = name.trim();
    if n.is_empty() || name.len() > 4096 {
        // Over-long names exceed PATH_MAX on extraction
        // targets and make ancestor/collision judging
        // quadratic in the name length; strict audit already
        // refused them while health/create called them fine.
        return true;
    }
    // NUL/control bytes can truncate or smuggle the name in
    // downstream C/terminal handling; never a real entry name.
    // Bidi/zero-width format controls likewise: they make a
    // name render as a different name (`evil\u{202e}txt.exe`),
    // which the strict audit already refused while listing
    // health called it clean.
    if n.chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return true;
    }
    if n.starts_with('/') || n.starts_with('\\') {
        return true;
    }
    let bytes = n.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return true; // drive letter
    }
    // Depth past the strict audit's cap is unsafe here too, so
    // health/create/extract never call a name fine that the
    // audit refuses (and ancestor judging stays bounded).
    if n.split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .count()
        > 64
    {
        return true;
    }
    // Windows strips trailing dots/spaces from each component,
    // so ".. ", ".. ." and ".." are the same traversal there;
    // judge the stripped component, not the raw bytes.
    n.split(['/', '\\']).any(|c| {
        let t = c.trim_end_matches(|ch: char| ch.is_whitespace());
        t == ".."
            || (t.len() > 2 && t.starts_with("..") && t[2..].chars().all(|x| x == '.' || x == ' '))
    })
}

/// The destination an entry name denotes, with spelling
/// noise that extraction (and Windows) normalizes away
/// removed: `./usr/bin` (the normal RPM/DEB payload
/// spelling), `usr//bin`, `usr/./bin`, and the backslash
/// spelling `usr\bin` are one destination, and duplicate /
/// collision / file-is-parent judging must use this key —
/// raw-string keys let a package carry both spellings past
/// convert preflight into an archive with two entries for
/// one destination. Case and trailing dots/spaces are kept:
/// those are judged separately (case collisions,
/// Windows-hostile), not silently folded here. The root
/// spellings (`.`, `./`) key to the empty string.
pub(crate) fn destination_key(name: &str) -> String {
    // Fast path: no spelling noise to remove.
    let trimmed = name.trim_end_matches('/');
    if !trimmed.contains('\\')
        && !trimmed.contains("//")
        && !trimmed.contains("/./")
        && !trimmed.starts_with("./")
        && !trimmed.ends_with("/.")
        && trimmed != "."
    {
        return trimmed.to_string();
    }
    name.split(['/', '\\'])
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// The payload-root directory spelling: `.` components
/// only, no leading separator. `./` is the root entry real
/// RPM/DEB packages carry; `/`, `//`, and `\\` key to the
/// same empty destination but are absolute/UNC roots some
/// extractors strip and others honour, so they are not
/// benign root spellings anywhere.
pub(crate) fn is_payload_root(name: &str) -> bool {
    let mut saw_dot = false;
    for comp in name.split(['/', '\\']) {
        if comp.is_empty() {
            // A leading separator is an absolute root;
            // interior/trailing empties are spelling noise
            // only after a dot component.
            if !saw_dot {
                return false;
            }
        } else if comp == "." {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_dot
}

/// Canonical decomposition of one precomposed Latin letter
/// into base + combining mark(s), for the destination fold.
/// Only the letters whose NFC/NFD spellings real filesystems
/// unify (Latin-1 + Latin Extended-A); anything else is
/// returned as itself. This is deliberately not a general
/// Unicode normalizer: it covers the collision shape that
/// bites on APFS/NTFS without a Unicode table dependency.
pub(crate) fn decompose_latin(c: char, out: &mut String) {
    // Hangul syllables decompose algorithmically into
    // conjoining jamo (Unicode canonical decomposition);
    // APFS unifies the syllable and jamo spellings.
    let cp = c as u32;
    if (0xAC00..0xD7A4).contains(&cp) {
        let idx = cp - 0xAC00;
        let lead = 0x1100 + idx / 588;
        let vowel = 0x1161 + (idx % 588) / 28;
        let tail = idx % 28;
        out.push(char::from_u32(lead).unwrap());
        out.push(char::from_u32(vowel).unwrap());
        if tail != 0 {
            out.push(char::from_u32(0x11A7 + tail).unwrap());
        }
        return;
    }
    // Cyrillic Extended, Latin Extended-B two-mark
    // letters, and combining-mark canonical singletons:
    // decompositions APFS/NTFS unify that the tables
    // below did not reach.
    let extra11: Option<&str> = match c {
        '\u{0340}' => Some("\u{0300}"),
        '\u{0341}' => Some("\u{0301}"),
        '\u{0343}' => Some("\u{0313}"),
        '\u{0344}' => Some("\u{0308}\u{0301}"),
        '\u{01de}' | '\u{01df}' => Some("a\u{0308}\u{0304}"),
        '\u{01e0}' | '\u{01e1}' => Some("a\u{0304}\u{0307}"),
        '\u{01e2}' | '\u{01e3}' => Some("\u{00e6}\u{0304}"),
        '\u{01e4}' | '\u{01e5}' => Some("g\u{0304}"),
        '\u{01e6}' | '\u{01e7}' => Some("g\u{030c}"),
        '\u{01e8}' | '\u{01e9}' => Some("k\u{030c}"),
        '\u{01ea}' | '\u{01eb}' => Some("o\u{0328}"),
        '\u{01ec}' | '\u{01ed}' => Some("o\u{0328}\u{0304}"),
        '\u{01ee}' | '\u{01ef}' => Some("\u{0292}\u{030c}"),
        '\u{01f0}' => Some("j\u{030c}"),
        '\u{01f4}' | '\u{01f5}' => Some("g\u{0301}"),
        '\u{01f8}' | '\u{01f9}' => Some("n\u{0300}"),
        '\u{01fa}' | '\u{01fb}' => Some("a\u{030a}\u{0301}"),
        '\u{01fc}' | '\u{01fd}' => Some("\u{00e6}\u{0301}"),
        '\u{01fe}' | '\u{01ff}' => Some("\u{00f8}\u{0301}"),
        '\u{022a}' | '\u{022b}' => Some("o\u{0308}\u{0304}"),
        '\u{022c}' | '\u{022d}' => Some("o\u{0303}\u{0304}"),
        '\u{0230}' | '\u{0231}' => Some("o\u{0307}\u{0304}"),
        '\u{1e9b}' => Some("\u{017f}\u{0307}"),
        // Latin Extended Additional two-mark letters: the
        // one-mark table below folded these with only the
        // first mark (colliding with the one-mark letter,
        // apart from the decomposed spelling).
        '\u{1e08}' | '\u{1e09}' => Some("c\u{0327}\u{0301}"),
        '\u{1e14}' | '\u{1e15}' => Some("e\u{0304}\u{0300}"),
        '\u{1e16}' | '\u{1e17}' => Some("e\u{0304}\u{0301}"),
        '\u{1e1c}' | '\u{1e1d}' => Some("e\u{0327}\u{0306}"),
        '\u{1e2e}' | '\u{1e2f}' => Some("i\u{0308}\u{0301}"),
        '\u{1e38}' | '\u{1e39}' => Some("l\u{0323}\u{0304}"),
        '\u{1e4c}' | '\u{1e4d}' => Some("o\u{0303}\u{0301}"),
        '\u{1e4e}' | '\u{1e4f}' => Some("o\u{0303}\u{0308}"),
        '\u{1e50}' | '\u{1e51}' => Some("o\u{0304}\u{0300}"),
        '\u{1e52}' | '\u{1e53}' => Some("o\u{0304}\u{0301}"),
        '\u{1e5c}' | '\u{1e5d}' => Some("r\u{0323}\u{0304}"),
        '\u{1e64}' | '\u{1e65}' => Some("s\u{0301}\u{0307}"),
        '\u{1e66}' | '\u{1e67}' => Some("s\u{030c}\u{0307}"),
        '\u{1e68}' | '\u{1e69}' => Some("s\u{0323}\u{0307}"),
        '\u{1e78}' | '\u{1e79}' => Some("u\u{0303}\u{0301}"),
        '\u{1e7a}' | '\u{1e7b}' => Some("u\u{0304}\u{0308}"),
        '\u{0400}' | '\u{0450}' => Some("\u{0435}\u{0300}"),
        '\u{040d}' | '\u{045d}' => Some("\u{0438}\u{0300}"),
        '\u{04d0}' | '\u{04d1}' => Some("\u{0430}\u{0306}"),
        '\u{04d2}' | '\u{04d3}' => Some("\u{0430}\u{0308}"),
        '\u{04d6}' | '\u{04d7}' => Some("\u{0435}\u{0306}"),
        '\u{04da}' | '\u{04db}' => Some("\u{04d9}\u{0308}"),
        '\u{04dc}' | '\u{04dd}' => Some("\u{0436}\u{0308}"),
        '\u{04de}' | '\u{04df}' => Some("\u{0437}\u{0308}"),
        '\u{04e2}' | '\u{04e3}' => Some("\u{0438}\u{0304}"),
        '\u{04e4}' | '\u{04e5}' => Some("\u{0438}\u{0308}"),
        '\u{04e6}' | '\u{04e7}' => Some("\u{043e}\u{0308}"),
        '\u{04ea}' | '\u{04eb}' => Some("\u{04e9}\u{0308}"),
        '\u{04ec}' | '\u{04ed}' => Some("\u{044d}\u{0308}"),
        '\u{04ee}' | '\u{04ef}' => Some("\u{0443}\u{0304}"),
        '\u{04f0}' | '\u{04f1}' => Some("\u{0443}\u{0308}"),
        '\u{04f2}' | '\u{04f3}' => Some("\u{0443}\u{030b}"),
        '\u{04f4}' | '\u{04f5}' => Some("\u{0447}\u{0308}"),
        '\u{04f8}' | '\u{04f9}' => Some("\u{044b}\u{0308}"),
        // Indic two-part vowel signs / nukta letters and
        // Tibetan vowel signs / subjoined letters: canonical
        // decompositions outside the tables above.
        '\u{0929}' => Some("\u{0928}\u{093c}"),
        '\u{0931}' => Some("\u{0930}\u{093c}"),
        '\u{0934}' => Some("\u{0933}\u{093c}"),
        '\u{09cb}' => Some("\u{09c7}\u{09be}"),
        '\u{09cc}' => Some("\u{09c7}\u{09d7}"),
        '\u{0b48}' => Some("\u{0b47}\u{0b56}"),
        '\u{0b4b}' => Some("\u{0b47}\u{0b3e}"),
        '\u{0b4c}' => Some("\u{0b47}\u{0b57}"),
        '\u{0b5c}' => Some("\u{0b21}\u{0b3c}"),
        '\u{0b5d}' => Some("\u{0b22}\u{0b3c}"),
        '\u{0b94}' => Some("\u{0b92}\u{0bd7}"),
        '\u{0bca}' => Some("\u{0bc6}\u{0bbe}"),
        '\u{0bcb}' => Some("\u{0bc7}\u{0bbe}"),
        '\u{0bcc}' => Some("\u{0bc6}\u{0bd7}"),
        '\u{0c48}' => Some("\u{0c46}\u{0c56}"),
        '\u{0cc0}' => Some("\u{0cbf}\u{0cd5}"),
        '\u{0cc7}' => Some("\u{0cc6}\u{0cd5}"),
        '\u{0cc8}' => Some("\u{0cc6}\u{0cd6}"),
        '\u{0cca}' => Some("\u{0cc6}\u{0cc2}"),
        '\u{0ccb}' => Some("\u{0cc6}\u{0cc2}\u{0cd5}"),
        '\u{0d4a}' => Some("\u{0d46}\u{0d3e}"),
        '\u{0d4b}' => Some("\u{0d47}\u{0d3e}"),
        '\u{0d4c}' => Some("\u{0d46}\u{0d57}"),
        '\u{0f43}' => Some("\u{0f42}\u{0fb7}"),
        '\u{0f4d}' => Some("\u{0f4c}\u{0fb7}"),
        '\u{0f52}' => Some("\u{0f51}\u{0fb7}"),
        '\u{0f57}' => Some("\u{0f56}\u{0fb7}"),
        '\u{0f5c}' => Some("\u{0f5b}\u{0fb7}"),
        '\u{0f69}' => Some("\u{0f40}\u{0fb5}"),
        '\u{0f73}' => Some("\u{0f71}\u{0f72}"),
        '\u{0f75}' => Some("\u{0f71}\u{0f74}"),
        '\u{0f76}' => Some("\u{0fb2}\u{0f80}"),
        '\u{0f78}' => Some("\u{0fb3}\u{0f80}"),
        '\u{0f81}' => Some("\u{0f71}\u{0f80}"),
        '\u{0f93}' => Some("\u{0f92}\u{0fb7}"),
        '\u{0f9d}' => Some("\u{0f9c}\u{0fb7}"),
        '\u{0fa2}' => Some("\u{0fa1}\u{0fb7}"),
        '\u{0fa7}' => Some("\u{0fa6}\u{0fb7}"),
        '\u{0fac}' => Some("\u{0fab}\u{0fb7}"),
        '\u{0fb9}' => Some("\u{0f90}\u{0fb5}"),
        // Greek capital varia/oxia/macron/vrachy letters,
        // prosgegrammeni, and Hebrew yod-hiriq: canonical
        // decompositions the tables below did not reach
        // (the oxia capitals decompose via the tonos
        // capitals, e.g. U+1FBB -> U+0386 -> alpha+0301).
        '\u{1fb8}' => Some("\u{03b1}\u{0306}"),
        '\u{1fb9}' => Some("\u{03b1}\u{0304}"),
        '\u{1fba}' => Some("\u{03b1}\u{0300}"),
        '\u{1fbb}' => Some("\u{03b1}\u{0301}"),
        '\u{1fbe}' => Some("\u{03b9}"),
        '\u{1fc8}' => Some("\u{03b5}\u{0300}"),
        '\u{1fc9}' => Some("\u{03b5}\u{0301}"),
        '\u{1fca}' => Some("\u{03b7}\u{0300}"),
        '\u{1fcb}' => Some("\u{03b7}\u{0301}"),
        '\u{1fd8}' => Some("\u{03b9}\u{0306}"),
        '\u{1fd9}' => Some("\u{03b9}\u{0304}"),
        '\u{1fda}' => Some("\u{03b9}\u{0300}"),
        '\u{1fdb}' => Some("\u{03b9}\u{0301}"),
        '\u{1fe8}' => Some("\u{03c5}\u{0306}"),
        '\u{1fe9}' => Some("\u{03c5}\u{0304}"),
        '\u{1fea}' => Some("\u{03c5}\u{0300}"),
        '\u{1feb}' => Some("\u{03c5}\u{0301}"),
        '\u{1ff8}' => Some("\u{03bf}\u{0300}"),
        '\u{1ff9}' => Some("\u{03bf}\u{0301}"),
        '\u{1ffa}' => Some("\u{03c9}\u{0300}"),
        '\u{1ffb}' => Some("\u{03c9}\u{0301}"),
        '\u{fb1d}' => Some("\u{05d9}\u{05b4}"),
        // Pinyin u-umlaut tones, Arabic madda, Greek
        // small macron/vrachy, Cyrillic zhe-breve.
        '\u{01d5}' | '\u{01d6}' => Some("u\u{0308}\u{0304}"),
        '\u{01d7}' | '\u{01d8}' => Some("u\u{0308}\u{0301}"),
        '\u{01d9}' | '\u{01da}' => Some("u\u{0308}\u{030c}"),
        '\u{01db}' | '\u{01dc}' => Some("u\u{0308}\u{0300}"),
        '\u{0622}' => Some("\u{0627}\u{0653}"),
        '\u{0623}' => Some("\u{0627}\u{0654}"),
        '\u{0625}' => Some("\u{0627}\u{0655}"),
        '\u{1fb0}' => Some("\u{03b1}\u{0306}"),
        '\u{1fb1}' => Some("\u{03b1}\u{0304}"),
        '\u{1fd0}' => Some("\u{03b9}\u{0306}"),
        '\u{1fd1}' => Some("\u{03b9}\u{0304}"),
        '\u{1fe0}' => Some("\u{03c5}\u{0306}"),
        '\u{1fe1}' => Some("\u{03c5}\u{0304}"),
        '\u{04c1}' | '\u{04c2}' => Some("\u{0436}\u{0306}"),
        _ => None,
    };
    if let Some(decomposed) = extra11 {
        out.push_str(decomposed);
        return;
    }
    // Vietnamese / Latin Extended Additional two-mark
    // letters: base + shape mark + tone/dot mark. The fold
    // reorders combining marks by class afterwards, so the
    // emitted order need only carry the right marks.
    let viet: Option<(char, char, Option<char>)> = match c {
        '\u{1ea0}' | '\u{1ea1}' => Some(('a', '\u{0323}', None)),
        '\u{1ea2}' | '\u{1ea3}' => Some(('a', '\u{0309}', None)),
        '\u{1ea4}' | '\u{1ea5}' => Some(('a', '\u{0302}', Some('\u{0301}'))),
        '\u{1ea6}' | '\u{1ea7}' => Some(('a', '\u{0302}', Some('\u{0300}'))),
        '\u{1ea8}' | '\u{1ea9}' => Some(('a', '\u{0302}', Some('\u{0309}'))),
        '\u{1eaa}' | '\u{1eab}' => Some(('a', '\u{0302}', Some('\u{0303}'))),
        '\u{1eac}' | '\u{1ead}' => Some(('a', '\u{0302}', Some('\u{0323}'))),
        '\u{1eae}' | '\u{1eaf}' => Some(('a', '\u{0306}', Some('\u{0301}'))),
        '\u{1eb0}' | '\u{1eb1}' => Some(('a', '\u{0306}', Some('\u{0300}'))),
        '\u{1eb2}' | '\u{1eb3}' => Some(('a', '\u{0306}', Some('\u{0309}'))),
        '\u{1eb4}' | '\u{1eb5}' => Some(('a', '\u{0306}', Some('\u{0303}'))),
        '\u{1eb6}' | '\u{1eb7}' => Some(('a', '\u{0306}', Some('\u{0323}'))),
        '\u{1eb8}' | '\u{1eb9}' => Some(('e', '\u{0323}', None)),
        '\u{1eba}' | '\u{1ebb}' => Some(('e', '\u{0309}', None)),
        '\u{1ebc}' | '\u{1ebd}' => Some(('e', '\u{0303}', None)),
        '\u{1ebe}' | '\u{1ebf}' => Some(('e', '\u{0302}', Some('\u{0301}'))),
        '\u{1ec0}' | '\u{1ec1}' => Some(('e', '\u{0302}', Some('\u{0300}'))),
        '\u{1ec2}' | '\u{1ec3}' => Some(('e', '\u{0302}', Some('\u{0309}'))),
        '\u{1ec4}' | '\u{1ec5}' => Some(('e', '\u{0302}', Some('\u{0303}'))),
        '\u{1ec6}' | '\u{1ec7}' => Some(('e', '\u{0302}', Some('\u{0323}'))),
        '\u{1ec8}' | '\u{1ec9}' => Some(('i', '\u{0309}', None)),
        '\u{1eca}' | '\u{1ecb}' => Some(('i', '\u{0323}', None)),
        '\u{1ecc}' | '\u{1ecd}' => Some(('o', '\u{0323}', None)),
        '\u{1ece}' | '\u{1ecf}' => Some(('o', '\u{0309}', None)),
        '\u{1ed0}' | '\u{1ed1}' => Some(('o', '\u{0302}', Some('\u{0301}'))),
        '\u{1ed2}' | '\u{1ed3}' => Some(('o', '\u{0302}', Some('\u{0300}'))),
        '\u{1ed4}' | '\u{1ed5}' => Some(('o', '\u{0302}', Some('\u{0309}'))),
        '\u{1ed6}' | '\u{1ed7}' => Some(('o', '\u{0302}', Some('\u{0303}'))),
        '\u{1ed8}' | '\u{1ed9}' => Some(('o', '\u{0302}', Some('\u{0323}'))),
        '\u{1eda}' | '\u{1edb}' => Some(('o', '\u{031b}', Some('\u{0301}'))),
        '\u{1edc}' | '\u{1edd}' => Some(('o', '\u{031b}', Some('\u{0300}'))),
        '\u{1ede}' | '\u{1edf}' => Some(('o', '\u{031b}', Some('\u{0309}'))),
        '\u{1ee0}' | '\u{1ee1}' => Some(('o', '\u{031b}', Some('\u{0303}'))),
        '\u{1ee2}' | '\u{1ee3}' => Some(('o', '\u{031b}', Some('\u{0323}'))),
        '\u{1ee4}' | '\u{1ee5}' => Some(('u', '\u{0323}', None)),
        '\u{1ee6}' | '\u{1ee7}' => Some(('u', '\u{0309}', None)),
        '\u{1ee8}' | '\u{1ee9}' => Some(('u', '\u{031b}', Some('\u{0301}'))),
        '\u{1eea}' | '\u{1eeb}' => Some(('u', '\u{031b}', Some('\u{0300}'))),
        '\u{1eec}' | '\u{1eed}' => Some(('u', '\u{031b}', Some('\u{0309}'))),
        '\u{1eee}' | '\u{1eef}' => Some(('u', '\u{031b}', Some('\u{0303}'))),
        '\u{1ef0}' | '\u{1ef1}' => Some(('u', '\u{031b}', Some('\u{0323}'))),
        '\u{1ef2}' | '\u{1ef3}' => Some(('y', '\u{0300}', None)),
        '\u{1ef4}' | '\u{1ef5}' => Some(('y', '\u{0323}', None)),
        '\u{1ef6}' | '\u{1ef7}' => Some(('y', '\u{0309}', None)),
        '\u{1ef8}' | '\u{1ef9}' => Some(('y', '\u{0303}', None)),
        _ => None,
    };
    if let Some((base, mark, tone)) = viet {
        out.push(base);
        out.push(mark);
        if let Some(tone) = tone {
            out.push(tone);
        }
        return;
    }
    // Indic nukta / two-part vowel letters and the rest
    // of Greek Extended: canonical decompositions APFS
    // unifies exactly as it does Latin.
    let indic_greek: Option<&str> = match c {
        '\u{0958}' => Some("\u{0915}\u{093c}"),
        '\u{0959}' => Some("\u{0916}\u{093c}"),
        '\u{095a}' => Some("\u{0917}\u{093c}"),
        '\u{095b}' => Some("\u{091c}\u{093c}"),
        '\u{095c}' => Some("\u{0921}\u{093c}"),
        '\u{095d}' => Some("\u{0922}\u{093c}"),
        '\u{095e}' => Some("\u{092b}\u{093c}"),
        '\u{095f}' => Some("\u{092f}\u{093c}"),
        '\u{09dc}' => Some("\u{09a1}\u{09bc}"),
        '\u{09dd}' => Some("\u{09a2}\u{09bc}"),
        '\u{09df}' => Some("\u{09af}\u{09bc}"),
        '\u{0d4a}' => Some("\u{0d46}\u{0d3e}"),
        '\u{0d4b}' => Some("\u{0d47}\u{0d3e}"),
        '\u{0d4c}' => Some("\u{0d46}\u{0d57}"),
        '\u{0cc0}' => Some("\u{0cbf}\u{0cd5}"),
        '\u{0cc8}' => Some("\u{0cc6}\u{0cd6}"),
        '\u{1f22}' | '\u{1f2a}' => Some("\u{03b7}\u{0313}\u{0300}"),
        '\u{1f23}' | '\u{1f2b}' => Some("\u{03b7}\u{0314}\u{0300}"),
        '\u{1f24}' | '\u{1f2c}' => Some("\u{03b7}\u{0313}\u{0301}"),
        '\u{1f25}' | '\u{1f2d}' => Some("\u{03b7}\u{0314}\u{0301}"),
        '\u{1f26}' | '\u{1f2e}' => Some("\u{03b7}\u{0313}\u{0342}"),
        '\u{1f27}' | '\u{1f2f}' => Some("\u{03b7}\u{0314}\u{0342}"),
        '\u{1f32}' | '\u{1f3a}' => Some("\u{03b9}\u{0313}\u{0300}"),
        '\u{1f33}' | '\u{1f3b}' => Some("\u{03b9}\u{0314}\u{0300}"),
        '\u{1f34}' | '\u{1f3c}' => Some("\u{03b9}\u{0313}\u{0301}"),
        '\u{1f35}' | '\u{1f3d}' => Some("\u{03b9}\u{0314}\u{0301}"),
        '\u{1f36}' | '\u{1f3e}' => Some("\u{03b9}\u{0313}\u{0342}"),
        '\u{1f37}' | '\u{1f3f}' => Some("\u{03b9}\u{0314}\u{0342}"),
        '\u{1f42}' | '\u{1f4a}' => Some("\u{03bf}\u{0313}\u{0300}"),
        '\u{1f43}' | '\u{1f4b}' => Some("\u{03bf}\u{0314}\u{0300}"),
        '\u{1f44}' | '\u{1f4c}' => Some("\u{03bf}\u{0313}\u{0301}"),
        '\u{1f45}' | '\u{1f4d}' => Some("\u{03bf}\u{0314}\u{0301}"),
        '\u{1f52}' => Some("\u{03c5}\u{0313}\u{0300}"),
        '\u{1f53}' | '\u{1f5b}' => Some("\u{03c5}\u{0314}\u{0300}"),
        '\u{1f54}' => Some("\u{03c5}\u{0313}\u{0301}"),
        '\u{1f55}' | '\u{1f5d}' => Some("\u{03c5}\u{0314}\u{0301}"),
        '\u{1f56}' => Some("\u{03c5}\u{0313}\u{0342}"),
        '\u{1f57}' | '\u{1f5f}' => Some("\u{03c5}\u{0314}\u{0342}"),
        '\u{1f62}' | '\u{1f6a}' => Some("\u{03c9}\u{0313}\u{0300}"),
        '\u{1f63}' | '\u{1f6b}' => Some("\u{03c9}\u{0314}\u{0300}"),
        '\u{1f64}' | '\u{1f6c}' => Some("\u{03c9}\u{0313}\u{0301}"),
        '\u{1f65}' | '\u{1f6d}' => Some("\u{03c9}\u{0314}\u{0301}"),
        '\u{1f66}' | '\u{1f6e}' => Some("\u{03c9}\u{0313}\u{0342}"),
        '\u{1f67}' | '\u{1f6f}' => Some("\u{03c9}\u{0314}\u{0342}"),
        '\u{1f80}' | '\u{1f88}' => Some("\u{03b1}\u{0313}\u{0345}"),
        '\u{1f81}' | '\u{1f89}' => Some("\u{03b1}\u{0314}\u{0345}"),
        '\u{1f82}' | '\u{1f8a}' => Some("\u{03b1}\u{0313}\u{0300}\u{0345}"),
        '\u{1f83}' | '\u{1f8b}' => Some("\u{03b1}\u{0314}\u{0300}\u{0345}"),
        '\u{1f84}' | '\u{1f8c}' => Some("\u{03b1}\u{0313}\u{0301}\u{0345}"),
        '\u{1f85}' | '\u{1f8d}' => Some("\u{03b1}\u{0314}\u{0301}\u{0345}"),
        '\u{1f86}' | '\u{1f8e}' => Some("\u{03b1}\u{0313}\u{0342}\u{0345}"),
        '\u{1f87}' | '\u{1f8f}' => Some("\u{03b1}\u{0314}\u{0342}\u{0345}"),
        '\u{1f90}' | '\u{1f98}' => Some("\u{03b7}\u{0313}\u{0345}"),
        '\u{1f91}' | '\u{1f99}' => Some("\u{03b7}\u{0314}\u{0345}"),
        '\u{1f92}' | '\u{1f9a}' => Some("\u{03b7}\u{0313}\u{0300}\u{0345}"),
        '\u{1f93}' | '\u{1f9b}' => Some("\u{03b7}\u{0314}\u{0300}\u{0345}"),
        '\u{1f94}' | '\u{1f9c}' => Some("\u{03b7}\u{0313}\u{0301}\u{0345}"),
        '\u{1f95}' | '\u{1f9d}' => Some("\u{03b7}\u{0314}\u{0301}\u{0345}"),
        '\u{1f96}' | '\u{1f9e}' => Some("\u{03b7}\u{0313}\u{0342}\u{0345}"),
        '\u{1f97}' | '\u{1f9f}' => Some("\u{03b7}\u{0314}\u{0342}\u{0345}"),
        '\u{1fa0}' | '\u{1fa8}' => Some("\u{03c9}\u{0313}\u{0345}"),
        '\u{1fa1}' | '\u{1fa9}' => Some("\u{03c9}\u{0314}\u{0345}"),
        '\u{1fa2}' | '\u{1faa}' => Some("\u{03c9}\u{0313}\u{0300}\u{0345}"),
        '\u{1fa3}' | '\u{1fab}' => Some("\u{03c9}\u{0314}\u{0300}\u{0345}"),
        '\u{1fa4}' | '\u{1fac}' => Some("\u{03c9}\u{0313}\u{0301}\u{0345}"),
        '\u{1fa5}' | '\u{1fad}' => Some("\u{03c9}\u{0314}\u{0301}\u{0345}"),
        '\u{1fa6}' | '\u{1fae}' => Some("\u{03c9}\u{0313}\u{0342}\u{0345}"),
        '\u{1fa7}' | '\u{1faf}' => Some("\u{03c9}\u{0314}\u{0342}\u{0345}"),
        '\u{1fb2}' => Some("\u{03b1}\u{0300}\u{0345}"),
        '\u{1fb3}' | '\u{1fbc}' => Some("\u{03b1}\u{0345}"),
        '\u{1fb4}' => Some("\u{03b1}\u{0301}\u{0345}"),
        '\u{1fb6}' => Some("\u{03b1}\u{0342}"),
        '\u{1fb7}' => Some("\u{03b1}\u{0342}\u{0345}"),
        '\u{1fc2}' => Some("\u{03b7}\u{0300}\u{0345}"),
        '\u{1fc3}' | '\u{1fcc}' => Some("\u{03b7}\u{0345}"),
        '\u{1fc4}' => Some("\u{03b7}\u{0301}\u{0345}"),
        '\u{1fc6}' => Some("\u{03b7}\u{0342}"),
        '\u{1fc7}' => Some("\u{03b7}\u{0342}\u{0345}"),
        '\u{1ff2}' => Some("\u{03c9}\u{0300}\u{0345}"),
        '\u{1ff3}' | '\u{1ffc}' => Some("\u{03c9}\u{0345}"),
        '\u{1ff4}' => Some("\u{03c9}\u{0301}\u{0345}"),
        '\u{1ff6}' => Some("\u{03c9}\u{0342}"),
        '\u{1ff7}' => Some("\u{03c9}\u{0342}\u{0345}"),
        _ => None,
    };
    if let Some(decomposed) = indic_greek {
        out.push_str(decomposed);
        return;
    }
    // Greek Extended (polytonic) and Hebrew presentation
    // forms: canonical decompositions APFS unifies.
    let greek_hebrew: Option<&str> = match c {
        '\u{1f00}' | '\u{1f08}' => Some("\u{03b1}\u{0313}"),
        '\u{1f01}' | '\u{1f09}' => Some("\u{03b1}\u{0314}"),
        '\u{1f02}' | '\u{1f0a}' => Some("\u{03b1}\u{0313}\u{0300}"),
        '\u{1f03}' | '\u{1f0b}' => Some("\u{03b1}\u{0314}\u{0300}"),
        '\u{1f04}' | '\u{1f0c}' => Some("\u{03b1}\u{0313}\u{0301}"),
        '\u{1f05}' | '\u{1f0d}' => Some("\u{03b1}\u{0314}\u{0301}"),
        '\u{1f06}' | '\u{1f0e}' => Some("\u{03b1}\u{0313}\u{0342}"),
        '\u{1f07}' | '\u{1f0f}' => Some("\u{03b1}\u{0314}\u{0342}"),
        '\u{1f10}' | '\u{1f18}' => Some("\u{03b5}\u{0313}"),
        '\u{1f11}' | '\u{1f19}' => Some("\u{03b5}\u{0314}"),
        '\u{1f12}' | '\u{1f1a}' => Some("\u{03b5}\u{0313}\u{0300}"),
        '\u{1f13}' | '\u{1f1b}' => Some("\u{03b5}\u{0314}\u{0300}"),
        '\u{1f14}' | '\u{1f1c}' => Some("\u{03b5}\u{0313}\u{0301}"),
        '\u{1f15}' | '\u{1f1d}' => Some("\u{03b5}\u{0314}\u{0301}"),
        '\u{1f20}' | '\u{1f28}' => Some("\u{03b7}\u{0313}"),
        '\u{1f21}' | '\u{1f29}' => Some("\u{03b7}\u{0314}"),
        '\u{1f30}' | '\u{1f38}' => Some("\u{03b9}\u{0313}"),
        '\u{1f31}' | '\u{1f39}' => Some("\u{03b9}\u{0314}"),
        '\u{1f40}' | '\u{1f48}' => Some("\u{03bf}\u{0313}"),
        '\u{1f41}' | '\u{1f49}' => Some("\u{03bf}\u{0314}"),
        '\u{1f50}' | '\u{1f58}' => Some("\u{03c5}\u{0313}"),
        '\u{1f51}' | '\u{1f59}' => Some("\u{03c5}\u{0314}"),
        '\u{1f60}' | '\u{1f68}' => Some("\u{03c9}\u{0313}"),
        '\u{1f61}' | '\u{1f69}' => Some("\u{03c9}\u{0314}"),
        '\u{1f70}' => Some("\u{03b1}\u{0300}"),
        '\u{1f71}' => Some("\u{03b1}\u{0301}"),
        '\u{1f72}' => Some("\u{03b5}\u{0300}"),
        '\u{1f73}' => Some("\u{03b5}\u{0301}"),
        '\u{1f74}' => Some("\u{03b7}\u{0300}"),
        '\u{1f75}' => Some("\u{03b7}\u{0301}"),
        '\u{1f76}' => Some("\u{03b9}\u{0300}"),
        '\u{1f77}' => Some("\u{03b9}\u{0301}"),
        '\u{1f78}' => Some("\u{03bf}\u{0300}"),
        '\u{1f79}' => Some("\u{03bf}\u{0301}"),
        '\u{1f7a}' => Some("\u{03c5}\u{0300}"),
        '\u{1f7b}' => Some("\u{03c5}\u{0301}"),
        '\u{1f7c}' => Some("\u{03c9}\u{0300}"),
        '\u{1f7d}' => Some("\u{03c9}\u{0301}"),
        '\u{fb2a}' => Some("\u{05e9}\u{05c1}"),
        '\u{fb2b}' => Some("\u{05e9}\u{05c2}"),
        '\u{fb2c}' => Some("\u{05e9}\u{05bc}\u{05c1}"),
        '\u{fb2d}' => Some("\u{05e9}\u{05bc}\u{05c2}"),
        '\u{fb2e}' => Some("\u{05d0}\u{05b7}"),
        '\u{fb2f}' => Some("\u{05d0}\u{05b8}"),
        '\u{fb30}' => Some("\u{05d0}\u{05bc}"),
        '\u{fb31}' => Some("\u{05d1}\u{05bc}"),
        '\u{fb32}' => Some("\u{05d2}\u{05bc}"),
        '\u{fb33}' => Some("\u{05d3}\u{05bc}"),
        '\u{fb34}' => Some("\u{05d4}\u{05bc}"),
        '\u{fb35}' => Some("\u{05d5}\u{05bc}"),
        '\u{fb36}' => Some("\u{05d6}\u{05bc}"),
        '\u{fb38}' => Some("\u{05d8}\u{05bc}"),
        '\u{fb39}' => Some("\u{05d9}\u{05bc}"),
        '\u{fb3a}' => Some("\u{05da}\u{05bc}"),
        '\u{fb3b}' => Some("\u{05db}\u{05bc}"),
        '\u{fb3c}' => Some("\u{05dc}\u{05bc}"),
        '\u{fb3e}' => Some("\u{05de}\u{05bc}"),
        '\u{fb40}' => Some("\u{05e0}\u{05bc}"),
        '\u{fb41}' => Some("\u{05e1}\u{05bc}"),
        '\u{fb43}' => Some("\u{05e3}\u{05bc}"),
        '\u{fb44}' => Some("\u{05e4}\u{05bc}"),
        '\u{fb46}' => Some("\u{05e6}\u{05bc}"),
        '\u{fb47}' => Some("\u{05e7}\u{05bc}"),
        '\u{fb48}' => Some("\u{05e8}\u{05bc}"),
        '\u{fb49}' => Some("\u{05e9}\u{05bc}"),
        '\u{fb4a}' => Some("\u{05ea}\u{05bc}"),
        '\u{fb4b}' => Some("\u{05d5}\u{05b9}"),
        '\u{fb4c}' => Some("\u{05d1}\u{05bf}"),
        '\u{fb4d}' => Some("\u{05db}\u{05bf}"),
        '\u{fb4e}' => Some("\u{05e4}\u{05bf}"),
        _ => None,
    };
    if let Some(decomposed) = greek_hebrew {
        out.push_str(decomposed);
        return;
    }
    // Two-mark decompositions (Greek dialytika+tonos).
    match c {
        '\u{0390}' => {
            out.push_str("\u{03b9}\u{0308}\u{0301}");
            return;
        }
        '\u{03b0}' => {
            out.push_str("\u{03c5}\u{0308}\u{0301}");
            return;
        }
        _ => {}
    }
    let (base, mark): (char, char) = match c {
        // Greek tonos/dialytika and Cyrillic precomposed
        // letters: APFS normalization unifies NFC/NFD for
        // these exactly as for Latin.
        '\u{0386}' | '\u{03ac}' => ('\u{03b1}', '\u{0301}'),
        '\u{0388}' | '\u{03ad}' => ('\u{03b5}', '\u{0301}'),
        '\u{0389}' | '\u{03ae}' => ('\u{03b7}', '\u{0301}'),
        '\u{038a}' | '\u{03af}' => ('\u{03b9}', '\u{0301}'),
        '\u{038c}' | '\u{03cc}' => ('\u{03bf}', '\u{0301}'),
        '\u{038e}' | '\u{03cd}' => ('\u{03c5}', '\u{0301}'),
        '\u{038f}' | '\u{03ce}' => ('\u{03c9}', '\u{0301}'),
        '\u{03aa}' | '\u{03ca}' => ('\u{03b9}', '\u{0308}'),
        '\u{03ab}' | '\u{03cb}' => ('\u{03c5}', '\u{0308}'),
        '\u{0401}' | '\u{0451}' => ('\u{0435}', '\u{0308}'),
        '\u{0419}' | '\u{0439}' => ('\u{0438}', '\u{0306}'),
        '\u{0407}' | '\u{0457}' => ('\u{0456}', '\u{0308}'),
        '\u{0403}' | '\u{0453}' => ('\u{0433}', '\u{0301}'),
        '\u{040c}' | '\u{045c}' => ('\u{043a}', '\u{0301}'),
        '\u{040e}' | '\u{045e}' => ('\u{0443}', '\u{0306}'),
        '\u{00c0}' | '\u{00e0}' => ('a', '\u{0300}'),
        '\u{00c1}' | '\u{00e1}' => ('a', '\u{0301}'),
        '\u{00c2}' | '\u{00e2}' => ('a', '\u{0302}'),
        '\u{00c3}' | '\u{00e3}' => ('a', '\u{0303}'),
        '\u{00c4}' | '\u{00e4}' => ('a', '\u{0308}'),
        '\u{00c5}' | '\u{00e5}' | '\u{212b}' => ('a', '\u{030a}'),
        '\u{00c7}' | '\u{00e7}' => ('c', '\u{0327}'),
        '\u{00c8}' | '\u{00e8}' => ('e', '\u{0300}'),
        '\u{00c9}' | '\u{00e9}' => ('e', '\u{0301}'),
        '\u{00ca}' | '\u{00ea}' => ('e', '\u{0302}'),
        '\u{00cb}' | '\u{00eb}' => ('e', '\u{0308}'),
        '\u{00cc}' | '\u{00ec}' => ('i', '\u{0300}'),
        '\u{00cd}' | '\u{00ed}' => ('i', '\u{0301}'),
        '\u{00ce}' | '\u{00ee}' => ('i', '\u{0302}'),
        '\u{00cf}' | '\u{00ef}' => ('i', '\u{0308}'),
        '\u{00d1}' | '\u{00f1}' => ('n', '\u{0303}'),
        '\u{00d2}' | '\u{00f2}' => ('o', '\u{0300}'),
        '\u{00d3}' | '\u{00f3}' => ('o', '\u{0301}'),
        '\u{00d4}' | '\u{00f4}' => ('o', '\u{0302}'),
        '\u{00d5}' | '\u{00f5}' => ('o', '\u{0303}'),
        '\u{00d6}' | '\u{00f6}' => ('o', '\u{0308}'),
        '\u{00d8}' | '\u{00f8}' => ('o', '\u{0338}'),
        '\u{00d9}' | '\u{00f9}' => ('u', '\u{0300}'),
        '\u{00da}' | '\u{00fa}' => ('u', '\u{0301}'),
        '\u{00db}' | '\u{00fb}' => ('u', '\u{0302}'),
        '\u{00dc}' | '\u{00fc}' => ('u', '\u{0308}'),
        '\u{00dd}' | '\u{00fd}' => ('y', '\u{0301}'),
        '\u{00ff}' | '\u{0178}' => ('y', '\u{0308}'),
        '\u{0100}' | '\u{0101}' => ('a', '\u{0304}'),
        '\u{0102}' | '\u{0103}' => ('a', '\u{0306}'),
        '\u{0104}' | '\u{0105}' => ('a', '\u{0328}'),
        '\u{0106}' | '\u{0107}' => ('c', '\u{0301}'),
        '\u{0108}' | '\u{0109}' => ('c', '\u{0302}'),
        '\u{010a}' | '\u{010b}' => ('c', '\u{0307}'),
        '\u{010c}' | '\u{010d}' => ('c', '\u{030c}'),
        '\u{010e}' | '\u{010f}' => ('d', '\u{030c}'),
        '\u{0112}' | '\u{0113}' => ('e', '\u{0304}'),
        '\u{0114}' | '\u{0115}' => ('e', '\u{0306}'),
        '\u{0116}' | '\u{0117}' => ('e', '\u{0307}'),
        '\u{0118}' | '\u{0119}' => ('e', '\u{0328}'),
        '\u{011a}' | '\u{011b}' => ('e', '\u{030c}'),
        '\u{011c}' | '\u{011d}' => ('g', '\u{0302}'),
        '\u{011e}' | '\u{011f}' => ('g', '\u{0306}'),
        '\u{0120}' | '\u{0121}' => ('g', '\u{0307}'),
        '\u{0122}' | '\u{0123}' => ('g', '\u{0327}'),
        '\u{0124}' | '\u{0125}' => ('h', '\u{0302}'),
        '\u{0128}' | '\u{0129}' => ('i', '\u{0303}'),
        '\u{012a}' | '\u{012b}' => ('i', '\u{0304}'),
        '\u{012c}' | '\u{012d}' => ('i', '\u{0306}'),
        '\u{012e}' | '\u{012f}' => ('i', '\u{0328}'),
        '\u{0130}' => ('i', '\u{0307}'),
        '\u{0134}' | '\u{0135}' => ('j', '\u{0302}'),
        '\u{0136}' | '\u{0137}' => ('k', '\u{0327}'),
        '\u{0139}' | '\u{013a}' => ('l', '\u{0301}'),
        '\u{013b}' | '\u{013c}' => ('l', '\u{0327}'),
        '\u{013d}' | '\u{013e}' => ('l', '\u{030c}'),
        '\u{0143}' | '\u{0144}' => ('n', '\u{0301}'),
        '\u{0145}' | '\u{0146}' => ('n', '\u{0327}'),
        '\u{0147}' | '\u{0148}' => ('n', '\u{030c}'),
        '\u{014c}' | '\u{014d}' => ('o', '\u{0304}'),
        '\u{014e}' | '\u{014f}' => ('o', '\u{0306}'),
        '\u{0150}' | '\u{0151}' => ('o', '\u{030b}'),
        '\u{0154}' | '\u{0155}' => ('r', '\u{0301}'),
        '\u{0156}' | '\u{0157}' => ('r', '\u{0327}'),
        '\u{0158}' | '\u{0159}' => ('r', '\u{030c}'),
        '\u{015a}' | '\u{015b}' => ('s', '\u{0301}'),
        '\u{015c}' | '\u{015d}' => ('s', '\u{0302}'),
        '\u{015e}' | '\u{015f}' => ('s', '\u{0327}'),
        '\u{0160}' | '\u{0161}' => ('s', '\u{030c}'),
        '\u{0162}' | '\u{0163}' => ('t', '\u{0327}'),
        '\u{0164}' | '\u{0165}' => ('t', '\u{030c}'),
        '\u{0168}' | '\u{0169}' => ('u', '\u{0303}'),
        '\u{016a}' | '\u{016b}' => ('u', '\u{0304}'),
        '\u{016c}' | '\u{016d}' => ('u', '\u{0306}'),
        '\u{016e}' | '\u{016f}' => ('u', '\u{030a}'),
        '\u{0170}' | '\u{0171}' => ('u', '\u{030b}'),
        '\u{0172}' | '\u{0173}' => ('u', '\u{0328}'),
        '\u{0174}' | '\u{0175}' => ('w', '\u{0302}'),
        '\u{0176}' | '\u{0177}' => ('y', '\u{0302}'),
        '\u{0179}' | '\u{017a}' => ('z', '\u{0301}'),
        '\u{017b}' | '\u{017c}' => ('z', '\u{0307}'),
        '\u{017d}' | '\u{017e}' => ('z', '\u{030c}'),
        // Latin Extended-B / Additional and Greek Extended
        // precomposed letters APFS also unifies.
        '\u{01a0}' | '\u{01a1}' => ('o', '\u{031b}'),
        '\u{01af}' | '\u{01b0}' => ('u', '\u{031b}'),
        '\u{01cd}' | '\u{01ce}' => ('a', '\u{030c}'),
        '\u{01cf}' | '\u{01d0}' => ('i', '\u{030c}'),
        '\u{01d1}' | '\u{01d2}' => ('o', '\u{030c}'),
        '\u{01d3}' | '\u{01d4}' => ('u', '\u{030c}'),
        '\u{0200}' | '\u{0201}' => ('a', '\u{030f}'),
        '\u{0202}' | '\u{0203}' => ('a', '\u{0311}'),
        '\u{0204}' | '\u{0205}' => ('e', '\u{030f}'),
        '\u{0206}' | '\u{0207}' => ('e', '\u{0311}'),
        '\u{0208}' | '\u{0209}' => ('i', '\u{030f}'),
        '\u{020a}' | '\u{020b}' => ('i', '\u{0311}'),
        '\u{020c}' | '\u{020d}' => ('o', '\u{030f}'),
        '\u{020e}' | '\u{020f}' => ('o', '\u{0311}'),
        '\u{0210}' | '\u{0211}' => ('r', '\u{030f}'),
        '\u{0212}' | '\u{0213}' => ('r', '\u{0311}'),
        '\u{0214}' | '\u{0215}' => ('u', '\u{030f}'),
        '\u{0216}' | '\u{0217}' => ('u', '\u{0311}'),
        '\u{0218}' | '\u{0219}' => ('s', '\u{0326}'),
        '\u{021a}' | '\u{021b}' => ('t', '\u{0326}'),
        '\u{021e}' | '\u{021f}' => ('h', '\u{030c}'),
        '\u{0226}' | '\u{0227}' => ('a', '\u{0307}'),
        '\u{0228}' | '\u{0229}' => ('e', '\u{0327}'),
        '\u{022e}' | '\u{022f}' => ('o', '\u{0307}'),
        '\u{0232}' | '\u{0233}' => ('y', '\u{0304}'),
        '\u{1e00}' | '\u{1e01}' => ('a', '\u{0325}'),
        '\u{1e02}' | '\u{1e03}' => ('b', '\u{0307}'),
        '\u{1e04}' | '\u{1e05}' => ('b', '\u{0323}'),
        '\u{1e06}' | '\u{1e07}' => ('b', '\u{0331}'),
        '\u{1e08}' | '\u{1e09}' => ('c', '\u{0327}'),
        '\u{1e0a}' | '\u{1e0b}' => ('d', '\u{0307}'),
        '\u{1e0c}' | '\u{1e0d}' => ('d', '\u{0323}'),
        '\u{1e0e}' | '\u{1e0f}' => ('d', '\u{0331}'),
        '\u{1e10}' | '\u{1e11}' => ('d', '\u{0327}'),
        '\u{1e12}' | '\u{1e13}' => ('d', '\u{032d}'),
        '\u{1e14}' | '\u{1e15}' => ('e', '\u{0304}'),
        '\u{1e16}' | '\u{1e17}' => ('e', '\u{0300}'),
        '\u{1e18}' | '\u{1e19}' => ('e', '\u{032d}'),
        '\u{1e1a}' | '\u{1e1b}' => ('e', '\u{0330}'),
        '\u{1e1c}' | '\u{1e1d}' => ('e', '\u{0327}'),
        '\u{1e1e}' | '\u{1e1f}' => ('f', '\u{0307}'),
        '\u{1e20}' | '\u{1e21}' => ('g', '\u{0304}'),
        '\u{1e22}' | '\u{1e23}' => ('h', '\u{0307}'),
        '\u{1e24}' | '\u{1e25}' => ('h', '\u{0323}'),
        '\u{1e26}' | '\u{1e27}' => ('h', '\u{0308}'),
        '\u{1e28}' | '\u{1e29}' => ('h', '\u{0327}'),
        '\u{1e2a}' | '\u{1e2b}' => ('h', '\u{032e}'),
        '\u{1e2c}' | '\u{1e2d}' => ('i', '\u{0330}'),
        '\u{1e2e}' | '\u{1e2f}' => ('i', '\u{0308}'),
        '\u{1e30}' | '\u{1e31}' => ('k', '\u{0301}'),
        '\u{1e32}' | '\u{1e33}' => ('k', '\u{0323}'),
        '\u{1e34}' | '\u{1e35}' => ('k', '\u{0331}'),
        '\u{1e36}' | '\u{1e37}' => ('l', '\u{0323}'),
        '\u{1e38}' | '\u{1e39}' => ('l', '\u{0304}'),
        '\u{1e3a}' | '\u{1e3b}' => ('l', '\u{0331}'),
        '\u{1e3c}' | '\u{1e3d}' => ('l', '\u{032d}'),
        '\u{1e3e}' | '\u{1e3f}' => ('m', '\u{0301}'),
        '\u{1e40}' | '\u{1e41}' => ('m', '\u{0307}'),
        '\u{1e42}' | '\u{1e43}' => ('m', '\u{0323}'),
        '\u{1e44}' | '\u{1e45}' => ('n', '\u{0307}'),
        '\u{1e46}' | '\u{1e47}' => ('n', '\u{0323}'),
        '\u{1e48}' | '\u{1e49}' => ('n', '\u{0331}'),
        '\u{1e4a}' | '\u{1e4b}' => ('n', '\u{032d}'),
        '\u{1e4c}' | '\u{1e4d}' => ('o', '\u{0303}'),
        '\u{1e4e}' | '\u{1e4f}' => ('o', '\u{0308}'),
        '\u{1e50}' | '\u{1e51}' => ('o', '\u{0304}'),
        '\u{1e52}' | '\u{1e53}' => ('o', '\u{0300}'),
        '\u{1e54}' | '\u{1e55}' => ('p', '\u{0301}'),
        '\u{1e56}' | '\u{1e57}' => ('p', '\u{0307}'),
        '\u{1e58}' | '\u{1e59}' => ('r', '\u{0307}'),
        '\u{1e5a}' | '\u{1e5b}' => ('r', '\u{0323}'),
        '\u{1e5c}' | '\u{1e5d}' => ('r', '\u{0304}'),
        '\u{1e5e}' | '\u{1e5f}' => ('r', '\u{0331}'),
        '\u{1e60}' | '\u{1e61}' => ('s', '\u{0307}'),
        '\u{1e62}' | '\u{1e63}' => ('s', '\u{0323}'),
        '\u{1e64}' | '\u{1e65}' => ('s', '\u{0301}'),
        '\u{1e66}' | '\u{1e67}' => ('s', '\u{030c}'),
        '\u{1e68}' | '\u{1e69}' => ('s', '\u{0323}'),
        '\u{1e6a}' | '\u{1e6b}' => ('t', '\u{0307}'),
        '\u{1e6c}' | '\u{1e6d}' => ('t', '\u{0323}'),
        '\u{1e6e}' | '\u{1e6f}' => ('t', '\u{0331}'),
        '\u{1e70}' | '\u{1e71}' => ('t', '\u{032d}'),
        '\u{1e72}' | '\u{1e73}' => ('u', '\u{0324}'),
        '\u{1e74}' | '\u{1e75}' => ('u', '\u{0330}'),
        '\u{1e76}' | '\u{1e77}' => ('u', '\u{032d}'),
        '\u{1e78}' | '\u{1e79}' => ('u', '\u{0303}'),
        '\u{1e7a}' | '\u{1e7b}' => ('u', '\u{0304}'),
        '\u{1e7c}' | '\u{1e7d}' => ('v', '\u{0303}'),
        '\u{1e7e}' | '\u{1e7f}' => ('v', '\u{0323}'),
        '\u{1e80}' | '\u{1e81}' => ('w', '\u{0300}'),
        '\u{1e82}' | '\u{1e83}' => ('w', '\u{0301}'),
        '\u{1e84}' | '\u{1e85}' => ('w', '\u{0308}'),
        '\u{1e86}' | '\u{1e87}' => ('w', '\u{0307}'),
        '\u{1e88}' | '\u{1e89}' => ('w', '\u{0323}'),
        '\u{1e8a}' | '\u{1e8b}' => ('x', '\u{0307}'),
        '\u{1e8c}' | '\u{1e8d}' => ('x', '\u{0308}'),
        '\u{1e8e}' | '\u{1e8f}' => ('y', '\u{0307}'),
        '\u{1e90}' | '\u{1e91}' => ('z', '\u{0302}'),
        '\u{1e92}' | '\u{1e93}' => ('z', '\u{0323}'),
        '\u{1e94}' | '\u{1e95}' => ('z', '\u{0331}'),
        '\u{1e96}' => ('h', '\u{0331}'),
        '\u{1e97}' => ('t', '\u{0308}'),
        '\u{1e98}' => ('w', '\u{030a}'),
        '\u{1e99}' => ('y', '\u{030a}'),
        _ => {
            out.push(c);
            return;
        }
    };
    out.push(base);
    out.push(mark);
}

/// The destination as a case-insensitive, normalization-
/// insensitive, dot/space-stripping filesystem sees it:
/// `destination_key` spelling noise removed, trailing
/// dots/spaces stripped per component, Latin precomposed
/// letters decomposed (NFC and NFD spellings fold together,
/// as they do on APFS), then case-folded. Two names with
/// the same fold are one file on Windows/default macOS, so
/// duplicate/collision/file-is-parent judging everywhere
/// (health, create preflight, strict audit, extraction)
/// uses this one key instead of each surface inventing a
/// weaker fold the others do not share.

/// Compatibility spellings other toolchains/filesystems
/// normalize onto plain letters/digits (NFKC-style):
/// fullwidth ASCII, circled/parenthesized letters, roman
/// numerals, super/subscripts, halfwidth katakana, squared
/// Latin abbreviations, and the a/c-style signs. Folding
/// only canonical decompositions let `\u{24b6}.txt` and
/// `a.txt` (or a fullwidth reserved name) read as distinct
/// destinations. Returns true when `c` was rewritten.
/// Cyrillic/Greek letters that are visual homoglyphs of
/// Latin letters (confusable skeleton): a name differing
/// from a Latin name only by these renders as that name.
pub(crate) fn confusable_latin(c: char) -> Option<char> {
    Some(match c {
        '\u{0410}' | '\u{0391}' => 'A',
        '\u{0412}' | '\u{0392}' => 'B',
        '\u{0415}' | '\u{0395}' => 'E',
        '\u{041a}' | '\u{039a}' => 'K',
        '\u{041c}' | '\u{039c}' => 'M',
        '\u{041d}' | '\u{0397}' => 'H',
        '\u{041e}' | '\u{039f}' => 'O',
        '\u{0420}' | '\u{03a1}' => 'P',
        '\u{0421}' => 'C',
        '\u{0422}' | '\u{03a4}' => 'T',
        '\u{0425}' | '\u{03a7}' => 'X',
        '\u{0406}' | '\u{0399}' => 'I',
        '\u{0408}' => 'J',
        '\u{0405}' => 'S',
        '\u{0413}' => 'r',
        '\u{0430}' | '\u{03b1}' => 'a',
        '\u{0435}' => 'e',
        '\u{043e}' | '\u{03bf}' => 'o',
        '\u{0440}' | '\u{03c1}' => 'p',
        '\u{0441}' => 'c',
        '\u{0443}' => 'y',
        '\u{0445}' | '\u{03c7}' => 'x',
        '\u{0456}' | '\u{03b9}' => 'i',
        '\u{0458}' => 'j',
        '\u{0455}' => 's',
        '\u{04bb}' => 'h',
        '\u{03b5}' => 'e',
        '\u{03ba}' => 'k',
        '\u{03bd}' => 'v',
        '\u{03c4}' => 't',
        '\u{03c5}' => 'u',
        '\u{03c9}' => 'w',
        '\u{03f2}' => 'c',
        '\u{03f3}' => 'j',
        '\u{0251}' => 'a',
        '\u{0261}' => 'g',
        '\u{028a}' => 'u',
        '\u{0259}' => 'e',
        '\u{0254}' => 'c',
        // Greek Nu/Zeta/Upsilon and Cyrillic U are the
        // Latin N/Z/Y lookalikes the first skeleton missed
        // (visual NUL via Nu); Armenian o/u and Coptic
        // alpha/omicron/rho/sigma/tau likewise.
        '\u{039d}' => 'N',
        '\u{0396}' => 'Z',
        '\u{03a5}' | '\u{0423}' => 'Y',
        '\u{0585}' | '\u{2c9f}' => 'o',
        '\u{057d}' => 'u',
        '\u{2c81}' => 'a',
        '\u{2ca3}' => 'p',
        '\u{2ca5}' => 'c',
        '\u{2ca7}' => 't',
        // Cherokee syllables that render as Latin letters.
        '\u{13a2}' => 'I',
        '\u{13aa}' => 'D',
        '\u{13d4}' => 'W',
        '\u{13df}' => 'C',
        _ => return None,
    })
}

pub(crate) fn compatibility_fold_char(c: char, out: &mut String) -> bool {
    if c.is_ascii() {
        return false;
    }
    let cp = c as u32;
    let simple: Option<&str> = match c {
        '\u{ff01}'..='\u{ff5e}' => {
            out.push(char::from_u32(cp - 0xff01 + 0x21).unwrap_or(c));
            return true;
        }
        '\u{24b6}'..='\u{24cf}' => {
            out.push(char::from_u32(cp - 0x24b6 + 'a' as u32).unwrap_or(c));
            return true;
        }
        '\u{24d0}'..='\u{24e9}' => {
            out.push(char::from_u32(cp - 0x24d0 + 'a' as u32).unwrap_or(c));
            return true;
        }
        '\u{249c}'..='\u{24b5}' => {
            out.push('(');
            out.push(char::from_u32(cp - 0x249c + 'a' as u32).unwrap_or(c));
            out.push(')');
            return true;
        }
        '\u{24ea}' => Some("0"),
        '\u{2460}'..='\u{2473}' => {
            out.push_str(&(cp - 0x2460 + 1).to_string());
            return true;
        }
        '\u{2160}'..='\u{216b}' | '\u{2170}'..='\u{217b}' => {
            const ROMAN: [&str; 12] = [
                "i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x", "xi", "xii",
            ];
            let base = if cp >= 0x2170 { 0x2170 } else { 0x2160 };
            out.push_str(ROMAN[(cp - base) as usize]);
            return true;
        }
        '\u{00b9}' => Some("1"),
        '\u{00b2}' => Some("2"),
        '\u{00b3}' => Some("3"),
        '\u{2070}' => Some("0"),
        '\u{2074}'..='\u{2079}' => {
            out.push(char::from_u32(cp - 0x2074 + '4' as u32).unwrap_or(c));
            return true;
        }
        '\u{2080}'..='\u{2089}' => {
            out.push(char::from_u32(cp - 0x2080 + '0' as u32).unwrap_or(c));
            return true;
        }
        '\u{2100}' => Some("a/c"),
        '\u{2101}' => Some("a/s"),
        '\u{2105}' => Some("c/o"),
        '\u{2106}' => Some("c/u"),
        '\u{3371}' => Some("hpa"),
        '\u{338f}' => Some("kg"),
        '\u{339c}' => Some("mm"),
        '\u{339d}' => Some("cm"),
        '\u{339e}' => Some("km"),
        '\u{33a1}' => Some("m2"),
        '\u{33a5}' => Some("m3"),
        // Vulgar fractions and ordinal indicators render
        // as the plain spelling; keycap/VS16 sequences are
        // the digit they decorate.
        '\u{00bc}' => Some("1/4"),
        '\u{00bd}' => Some("1/2"),
        '\u{00be}' => Some("3/4"),
        '\u{2153}' => Some("1/3"),
        '\u{2154}' => Some("2/3"),
        '\u{215b}' => Some("1/8"),
        '\u{215c}' => Some("3/8"),
        '\u{215d}' => Some("5/8"),
        '\u{215e}' => Some("7/8"),
        '\u{00aa}' => Some("a"),
        '\u{00ba}' => Some("o"),
        '\u{fe0f}' | '\u{20e3}' => Some(""),
        '\u{fb00}' => Some("ff"),
        '\u{fb01}' => Some("fi"),
        '\u{fb02}' => Some("fl"),
        '\u{fb03}' => Some("ffi"),
        '\u{fb04}' => Some("ffl"),
        '\u{fb05}' | '\u{fb06}' => Some("st"),
        '\u{ff65}' => Some("\u{30fb}"),
        _ => None,
    };
    if let Some(text) = simple {
        out.push_str(text);
        return true;
    }
    // Roman numerals past XII, letterlike symbols,
    // modifier/subscript letters, small-form punctuation,
    // dot leaders, and homoglyph skeletons.
    let extra: Option<&str> = match c {
        '\u{216c}' | '\u{217c}' => Some("l"),
        '\u{216d}' | '\u{217d}' => Some("c"),
        '\u{216e}' | '\u{217e}' => Some("d"),
        '\u{216f}' | '\u{217f}' => Some("m"),
        '\u{2102}' | '\u{212d}' => Some("c"),
        '\u{2107}' | '\u{212f}' => Some("e"),
        '\u{210a}' => Some("g"),
        '\u{210b}' | '\u{210c}' | '\u{210d}' => Some("h"),
        '\u{210e}' | '\u{210f}' => Some("h"),
        '\u{2110}' | '\u{2111}' => Some("i"),
        '\u{2112}' | '\u{2113}' => Some("l"),
        '\u{2115}' => Some("n"),
        '\u{2118}' => Some("p"),
        '\u{2119}' => Some("p"),
        '\u{211a}' => Some("q"),
        '\u{211b}' | '\u{211c}' | '\u{211d}' => Some("r"),
        '\u{2124}' => Some("z"),
        '\u{212a}' => Some("k"),
        '\u{212b}' => Some("a\u{030a}"),
        '\u{212c}' => Some("b"),
        '\u{2130}' => Some("e"),
        '\u{2131}' => Some("f"),
        '\u{2133}' => Some("m"),
        '\u{2134}' => Some("o"),
        '\u{2145}' => Some("d"),
        '\u{2146}' => Some("d"),
        '\u{2147}' => Some("e"),
        '\u{2148}' => Some("i"),
        '\u{2149}' => Some("j"),
        '\u{1d43}' | '\u{2090}' => Some("a"),
        '\u{1d47}' => Some("b"),
        '\u{1d9c}' => Some("c"),
        '\u{1d48}' => Some("d"),
        '\u{1d49}' | '\u{2091}' => Some("e"),
        '\u{1da0}' => Some("f"),
        '\u{1d4d}' => Some("g"),
        '\u{02b0}' | '\u{2095}' => Some("h"),
        '\u{1d4f}' | '\u{2096}' => Some("k"),
        '\u{02e1}' | '\u{2097}' | '\u{1dab}' => Some("l"),
        '\u{1d50}' | '\u{2098}' | '\u{1dac}' => Some("m"),
        '\u{207f}' | '\u{2099}' | '\u{1db0}' => Some("n"),
        '\u{1d52}' | '\u{2092}' => Some("o"),
        '\u{1d56}' | '\u{209a}' => Some("p"),
        '\u{02b3}' | '\u{1d63}' => Some("r"),
        '\u{02e2}' | '\u{209b}' => Some("s"),
        '\u{1d57}' | '\u{209c}' => Some("t"),
        '\u{1d58}' | '\u{1d64}' => Some("u"),
        '\u{1d5b}' | '\u{1d65}' => Some("v"),
        '\u{02b7}' => Some("w"),
        '\u{02e3}' | '\u{2093}' => Some("x"),
        '\u{02b8}' => Some("y"),
        '\u{1dbb}' => Some("z"),
        '\u{02b2}' | '\u{2c7c}' => Some("j"),
        '\u{1d62}' => Some("i"),
        '\u{fe50}' | '\u{fe51}' => Some(","),
        '\u{fe52}' | '\u{2024}' => Some("."),
        '\u{2025}' => Some(".."),
        '\u{2026}' => Some("..."),
        '\u{fe54}' => Some(";"),
        '\u{fe55}' => Some(":"),
        '\u{fe56}' => Some("?"),
        '\u{fe57}' => Some("!"),
        '\u{fe59}' => Some("("),
        '\u{fe5a}' => Some(")"),
        '\u{fe5b}' => Some("{"),
        '\u{fe5c}' => Some("}"),
        '\u{fe5f}' => Some("#"),
        '\u{fe60}' => Some("@"),
        '\u{fe61}' => Some("*"),
        '\u{fe62}' => Some("+"),
        '\u{fe63}' => Some("-"),
        '\u{fe64}' => Some("<"),
        '\u{fe65}' => Some(">"),
        '\u{fe66}' => Some("="),
        '\u{fe68}' => Some("\\"),
        '\u{fe69}' => Some("$"),
        '\u{fe6a}' => Some("%"),
        _ => None,
    };
    if let Some(text) = extra {
        out.push_str(text);
        return true;
    }
    // Small capitals, squared / negative-circled /
    // negative-squared letters, and parenthesized digits
    // render as the plain letter/digit (small-caps CON,
    // squared CON, COM(parenthesized 1)).
    let small_cap: Option<char> = match c {
        '\u{a730}' => Some('f'),
        '\u{a731}' => Some('s'),
        // Modifier capitals (ᴬᴮᴰᴱᴳᴴᴵᴶᴷᴸᴹᴺᴼᴾᴿᵀᵁⱽᵂ).
        '\u{1d2c}' => Some('a'),
        '\u{1d2e}' => Some('b'),
        '\u{1d30}' => Some('d'),
        '\u{1d31}' => Some('e'),
        '\u{1d33}' => Some('g'),
        '\u{1d34}' => Some('h'),
        '\u{1d35}' => Some('i'),
        '\u{1d36}' => Some('j'),
        '\u{1d37}' => Some('k'),
        '\u{1d38}' => Some('l'),
        '\u{1d39}' => Some('m'),
        '\u{1d3a}' => Some('n'),
        '\u{1d3c}' => Some('o'),
        '\u{1d3e}' => Some('p'),
        '\u{1d3f}' => Some('r'),
        '\u{1d40}' => Some('t'),
        '\u{1d41}' => Some('u'),
        '\u{2c7d}' => Some('v'),
        '\u{1d42}' => Some('w'),
        '\u{1d00}' => Some('a'),
        '\u{0299}' => Some('b'),
        '\u{1d04}' => Some('c'),
        '\u{1d05}' => Some('d'),
        '\u{1d07}' => Some('e'),
        '\u{0262}' => Some('g'),
        '\u{029c}' => Some('h'),
        '\u{026a}' => Some('i'),
        '\u{1d0a}' => Some('j'),
        '\u{1d0b}' => Some('k'),
        '\u{029f}' => Some('l'),
        '\u{1d0d}' => Some('m'),
        '\u{0274}' => Some('n'),
        '\u{1d0f}' => Some('o'),
        '\u{1d18}' => Some('p'),
        '\u{0280}' | '\u{1d19}' => Some('r'),
        '\u{1d1b}' => Some('t'),
        '\u{1d1c}' => Some('u'),
        '\u{1d20}' => Some('v'),
        '\u{1d21}' => Some('w'),
        '\u{028f}' => Some('y'),
        '\u{1d22}' => Some('z'),
        _ => None,
    };
    if let Some(letter) = small_cap {
        out.push(letter);
        return true;
    }
    if (0x1f1e6..=0x1f1ff).contains(&cp) {
        // Regional-indicator letters spell the plain
        // letter they render as (flag sequences included).
        out.push(char::from_u32(cp - 0x1f1e6 + 'a' as u32).unwrap_or(c));
        return true;
    }
    if (0x1f130..=0x1f149).contains(&cp)
        || (0x1f150..=0x1f169).contains(&cp)
        || (0x1f170..=0x1f189).contains(&cp)
    {
        let base = if cp >= 0x1f170 {
            0x1f170
        } else if cp >= 0x1f150 {
            0x1f150
        } else {
            0x1f130
        };
        out.push(char::from_u32('a' as u32 + cp - base).unwrap_or(c));
        return true;
    }
    if (0x2474..=0x2487).contains(&cp) {
        out.push_str(&(cp - 0x2474 + 1).to_string());
        return true;
    }
    if (0x2776..=0x277f).contains(&cp) {
        out.push_str(&(cp - 0x2776 + 1).to_string());
        return true;
    }
    if let Some(latin) = confusable_latin(c) {
        out.push(latin);
        return true;
    }
    // Mathematical alphanumeric blocks: thirteen
    // 52-letter alphabets (bold/italic/script/fraktur/
    // double-struck/sans/mono and styles) plus five
    // digit alphabets. Holes in script/fraktur/
    // double-struck are unassigned; folding them is
    // harmless.
    const MATH_LETTERS: [u32; 13] = [
        0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0, 0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
        0x1d608, 0x1d63c, 0x1d670,
    ];
    for start in MATH_LETTERS {
        if (start..start + 52).contains(&cp) {
            let offset = cp - start;
            let base = if offset < 26 { 'A' } else { 'a' };
            out.push(char::from_u32(base as u32 + offset % 26).unwrap_or(c));
            return true;
        }
    }
    const MATH_DIGITS: [u32; 5] = [0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6];
    for start in MATH_DIGITS {
        if (start..start + 10).contains(&cp) {
            out.push(char::from_u32('0' as u32 + cp - start).unwrap_or(c));
            return true;
        }
    }
    // Halfwidth katakana (U+FF66..=U+FF9F) onto fullwidth.
    if ('\u{ff66}'..='\u{ff9f}').contains(&c) {
        const FULL: &str = "\u{30f2}\u{30a1}\u{30a3}\u{30a5}\u{30a7}\u{30a9}\u{30e3}\u{30e5}\u{30e7}\u{30c3}\u{30fc}\u{30a2}\u{30a4}\u{30a6}\u{30a8}\u{30aa}\u{30ab}\u{30ad}\u{30af}\u{30b1}\u{30b3}\u{30b5}\u{30b7}\u{30b9}\u{30bb}\u{30bd}\u{30bf}\u{30c1}\u{30c4}\u{30c6}\u{30c8}\u{30ca}\u{30cb}\u{30cc}\u{30cd}\u{30ce}\u{30cf}\u{30d2}\u{30d5}\u{30d8}\u{30db}\u{30de}\u{30df}\u{30e0}\u{30e1}\u{30e2}\u{30e4}\u{30e6}\u{30e8}\u{30e9}\u{30ea}\u{30eb}\u{30ec}\u{30ed}\u{30ef}\u{30f3}\u{309b}\u{309c}";
        if let Some(full) = FULL.chars().nth((cp - 0xff66) as usize) {
            out.push(full);
            return true;
        }
    }
    false
}

pub(crate) fn destination_fold(name: &str) -> String {
    // Whole-name ASCII fast path: no component needs
    // trailing dot/space stripping or dropping, so the
    // fold is one lowercase pass. Per-component work on
    // a 2000-component name, repeated across surfaces,
    // was the deep-name quadratic.
    if name.is_ascii() {
        let trimmed = name.trim_end_matches('/');
        if !trimmed.contains('\\')
            && !trimmed.contains("//")
            && !trimmed.contains("/.")
            && !trimmed.contains("./")
            && !trimmed.contains(". /")
            && !trimmed.contains(" /")
            && !trimmed.contains("/ ")
            && !trimmed.contains(':')
            && !trimmed.starts_with('.')
            && !trimmed.starts_with(' ')
            && !trimmed.ends_with(['.', ' '])
        {
            return trimmed.to_ascii_lowercase();
        }
    }
    // Fullwidth separator/dot/colon spellings are the
    // destination other toolchains normalize them to;
    // folding only ASCII let `dir\u{ff0f}evil.txt` and
    // `dir/evil.txt` (or an ADS spelling and its file)
    // read as distinct destinations.
    let normalized: String = name
        .chars()
        .flat_map(|c| match c {
            '\u{ff0f}' | '\u{ff3c}' | '\u{fe68}' => "/".chars().collect::<Vec<_>>(),
            '\u{ff0e}' | '\u{fe52}' | '\u{2024}' => ".".chars().collect(),
            '\u{2025}' => "..".chars().collect(),
            '\u{ff1a}' | '\u{fe55}' => ":".chars().collect(),
            _ => vec![c],
        })
        .collect();
    let mut out = String::new();
    for comp in normalized.split(['/', '\\']) {
        // An NTFS alternate-data-stream suffix names a
        // stream of the same file, not a second file.
        let comp = comp.split(':').next().unwrap_or(comp);
        // Unicode spaces at a component edge are the
        // trailing-space disguise in another alphabet;
        // collision judging must trim them like the
        // hostile-name judge does.
        let comp = comp.trim_end_matches(|c: char| {
            c == '.'
                || c == ' '
                || matches!(
                    c,
                    '\u{00a0}' | '\u{1680}' | '\u{2000}'
                        ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                )
        });
        // Leading space/Unicode-space edges are the same
        // disguise at the other end of the component.
        let comp = comp.trim_start_matches(|c: char| {
            c == ' '
                || matches!(
                    c,
                    '\u{00a0}' | '\u{1680}' | '\u{2000}'
                        ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                )
        });
        if comp.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        if comp.is_ascii() {
            // Fast path: no decomposition or combining marks
            // exist in ASCII, and ASCII case folding is
            // to_ascii_lowercase. Listing-scale folds (100k
            // entries x several surfaces) paid the full
            // Unicode path for plain names.
            out.extend(comp.bytes().map(|b| b.to_ascii_lowercase() as char));
            continue;
        }
        let mut decomposed = String::new();
        for c in comp.chars() {
            if compatibility_fold_char(c, &mut decomposed) {
                continue;
            }
            // Decompose, then compatibility-fold each
            // piece: a precomposed Greek/Cyrillic letter
            // and its decomposed spelling must reach the
            // same skeleton fold.
            let start = decomposed.len();
            decompose_latin(c, &mut decomposed);
            if decomposed[start..].chars().count() > 1
                || decomposed[start..]
                    .chars()
                    .next()
                    .is_some_and(|piece| confusable_latin(piece).is_some())
            {
                let pieces: Vec<char> = decomposed[start..].chars().collect();
                decomposed.truncate(start);
                for piece in pieces {
                    if !compatibility_fold_char(piece, &mut decomposed) {
                        decomposed.push(piece);
                    }
                }
            }
        }
        // Full case folding, not just lowercase: final sigma,
        // long s, micro sign, and dotless i fold onto a
        // different letter on NTFS/APFS, so lowercase alone
        // let those collisions through as distinct names.
        let mut folded: Vec<char> = Vec::new();
        for c in decomposed.chars().flat_map(|c| c.to_lowercase()) {
            // Full case folding expansions lowercase alone
            // misses: sharp s, U+0149, Armenian ech-yiwn
            // and the Armenian ligatures.
            match c {
                '\u{00df}' => folded.extend(['s', 's']),
                '\u{0149}' => folded.extend(['\u{02bc}', 'n']),
                '\u{0587}' => folded.extend(['\u{0565}', '\u{0582}']),
                '\u{fb13}' => folded.extend(['\u{0574}', '\u{0576}']),
                '\u{fb14}' => folded.extend(['\u{0574}', '\u{0565}']),
                '\u{fb15}' => folded.extend(['\u{0574}', '\u{056b}']),
                '\u{fb16}' => folded.extend(['\u{057e}', '\u{0576}']),
                '\u{fb17}' => folded.extend(['\u{0574}', '\u{056d}']),
                '\u{03c2}' => folded.push('\u{03c3}'),
                '\u{017f}' => folded.push('s'),
                '\u{00b5}' => folded.push('\u{03bc}'),
                '\u{0131}' => folded.push('i'),
                other => folded.push(confusable_latin(other).unwrap_or(other)),
            }
        }
        // Canonical combining-mark order: a+acute+cedilla and
        // a+cedilla+acute are one name after normalization.
        // Sort each run of combining marks by combining class
        // (cedilla/hook 202, below marks 220, above marks 230).
        let class = |c: char| match c {
            '\u{0321}' | '\u{0322}' | '\u{0327}' | '\u{0328}' => 202,
            '\u{0316}'..='\u{0333}' => 220,
            // Hebrew points / Arabic marks carry their own
            // canonical classes; ordering only the 0300
            // block left those spellings folding apart.
            '\u{05c5}' | '\u{05c7}' => 18,
            '\u{05bc}' => 21,
            '\u{05bd}' => 22,
            '\u{05bf}' => 23,
            '\u{05c1}' => 24,
            '\u{05c2}' => 25,
            '\u{05b0}'..='\u{05bb}' => 10,
            '\u{064b}'..='\u{0652}' => 27,
            '\u{0653}'..='\u{0655}' => 230,
            '\u{0670}' => 35,
            _ => 230,
        };
        let is_combining = |c: char| {
            matches!(c,
                '\u{0300}'..='\u{036f}'
                | '\u{0483}'..='\u{0489}'
                | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
                | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
                | '\u{0610}'..='\u{061a}'
                | '\u{064b}'..='\u{065f}' | '\u{0670}'
                | '\u{06d6}'..='\u{06dc}' | '\u{06df}'..='\u{06e4}'
                | '\u{06e7}'..='\u{06e8}' | '\u{06ea}'..='\u{06ed}'
                | '\u{0711}' | '\u{0730}'..='\u{074a}'
                | '\u{07a6}'..='\u{07b0}' | '\u{07eb}'..='\u{07f3}'
                | '\u{0816}'..='\u{0819}' | '\u{081b}'..='\u{0823}'
                | '\u{0825}'..='\u{0827}' | '\u{0829}'..='\u{082d}'
                | '\u{0859}'..='\u{085b}'
                | '\u{08e3}'..='\u{0902}' | '\u{093a}' | '\u{093c}'
                | '\u{0941}'..='\u{0948}' | '\u{094d}' | '\u{0951}'..='\u{0957}'
                | '\u{0962}'..='\u{0963}' | '\u{0981}' | '\u{09bc}'
                | '\u{09c1}'..='\u{09c4}' | '\u{09cd}' | '\u{09e2}'..='\u{09e3}'
                | '\u{0a01}'..='\u{0a02}' | '\u{0a3c}' | '\u{0a41}'..='\u{0a42}'
                | '\u{0a47}'..='\u{0a48}' | '\u{0a4b}'..='\u{0a4d}'
                | '\u{0a51}' | '\u{0a70}'..='\u{0a71}' | '\u{0a75}'
                | '\u{0a81}'..='\u{0a82}' | '\u{0abc}' | '\u{0ac1}'..='\u{0ac5}'
                | '\u{0ac7}'..='\u{0ac8}' | '\u{0acd}' | '\u{0ae2}'..='\u{0ae3}'
                | '\u{0b01}' | '\u{0b3c}' | '\u{0b3f}' | '\u{0b41}'..='\u{0b44}'
                | '\u{0b4d}' | '\u{0b56}' | '\u{0b62}'..='\u{0b63}' | '\u{0b82}'
                | '\u{0bc0}' | '\u{0bcd}'
                | '\u{0c3e}'..='\u{0c40}' | '\u{0c46}'..='\u{0c48}'
                | '\u{0c4a}'..='\u{0c4d}' | '\u{0c55}'..='\u{0c56}'
                | '\u{0c62}'..='\u{0c63}' | '\u{0c81}' | '\u{0cbc}'
                | '\u{0cbf}' | '\u{0cc6}' | '\u{0ccc}'..='\u{0ccd}'
                | '\u{0ce2}'..='\u{0ce3}'
                | '\u{0d01}' | '\u{0d41}'..='\u{0d44}' | '\u{0d4d}'
                | '\u{0d62}'..='\u{0d63}' | '\u{0dca}'
                | '\u{0dd2}'..='\u{0dd4}' | '\u{0dd6}'
                | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
                | '\u{0eb1}' | '\u{0eb4}'..='\u{0eb9}' | '\u{0ebb}'..='\u{0ebc}'
                | '\u{0ec8}'..='\u{0ecd}'
                | '\u{0f18}'..='\u{0f19}' | '\u{0f35}' | '\u{0f37}' | '\u{0f39}'
                | '\u{0f71}'..='\u{0f7e}' | '\u{0f80}'..='\u{0f84}'
                | '\u{0f86}'..='\u{0f87}' | '\u{0f8d}'..='\u{0f97}'
                | '\u{0f99}'..='\u{0fbc}' | '\u{0fbe}'..='\u{0fc5}'
                | '\u{0fc7}'..='\u{0fcc}' | '\u{0fce}'..='\u{0fcf}'
                | '\u{0fd3}'..='\u{0fd4}' | '\u{0fd9}'..='\u{0fda}'
                | '\u{0fe0}'..='\u{0fe9}' | '\u{0feb}'..='\u{0fec}'
                | '\u{0ff0}'..='\u{0ff1}'
                | '\u{1039}'..='\u{103a}' | '\u{103d}'..='\u{103e}'
                | '\u{1058}'..='\u{1059}' | '\u{105e}'..='\u{1060}'
                | '\u{1071}'..='\u{1074}' | '\u{1082}' | '\u{1085}'..='\u{1086}'
                | '\u{108d}' | '\u{109d}'
                | '\u{135d}'..='\u{135f}'
                | '\u{1712}'..='\u{1714}' | '\u{1732}'..='\u{1734}'
                | '\u{1752}'..='\u{1753}' | '\u{1772}'..='\u{1773}'
                | '\u{17b4}'..='\u{17b5}' | '\u{17b7}'..='\u{17bd}'
                | '\u{17c6}' | '\u{17c9}'..='\u{17d3}' | '\u{17dd}'
                | '\u{180b}'..='\u{180e}' | '\u{18a9}'
                | '\u{1920}'..='\u{1922}' | '\u{1927}'..='\u{1928}'
                | '\u{1932}' | '\u{1939}'..='\u{193b}'
                | '\u{1a17}'..='\u{1a18}' | '\u{1a1b}' | '\u{1a56}'
                | '\u{1a58}'..='\u{1a5e}' | '\u{1a60}' | '\u{1a62}'
                | '\u{1a65}'..='\u{1a6c}' | '\u{1a73}'..='\u{1a7c}' | '\u{1a7f}'
                | '\u{1ab0}'..='\u{1abe}'
                | '\u{1b00}'..='\u{1b03}' | '\u{1b34}' | '\u{1b36}'..='\u{1b3a}'
                | '\u{1b3c}' | '\u{1b42}'
                | '\u{1b6b}'..='\u{1b73}'
                | '\u{1b80}'..='\u{1b81}' | '\u{1ba2}'..='\u{1ba5}'
                | '\u{1ba8}'..='\u{1ba9}' | '\u{1bab}'
                | '\u{1be6}' | '\u{1be8}'..='\u{1be9}' | '\u{1bed}'
                | '\u{1bef}'..='\u{1bf1}'
                | '\u{1c2c}'..='\u{1c33}' | '\u{1c36}'..='\u{1c37}'
                | '\u{1cd0}'..='\u{1cd2}' | '\u{1cd4}'..='\u{1ce0}'
                | '\u{1ce2}'..='\u{1ce8}' | '\u{1ced}' | '\u{1cf4}'
                | '\u{1cf8}'..='\u{1cf9}'
                | '\u{1dc0}'..='\u{1df5}' | '\u{1dfc}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20f0}'
                | '\u{2cef}'..='\u{2cf1}'
                | '\u{2d7f}'
                | '\u{2de0}'..='\u{2dff}'
                | '\u{302a}'..='\u{302d}'
                | '\u{3099}'..='\u{309a}'
                | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
                | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
                | '\u{a802}' | '\u{a806}' | '\u{a80b}'
                | '\u{a825}'..='\u{a826}'
                | '\u{a8c4}' | '\u{a8e0}'..='\u{a8f1}'
                | '\u{a926}'..='\u{a92d}' | '\u{a947}'..='\u{a951}'
                | '\u{a980}'..='\u{a982}' | '\u{a9b3}' | '\u{a9b6}'..='\u{a9b9}'
                | '\u{a9bc}' | '\u{a9e5}'
                | '\u{aa29}'..='\u{aa2e}' | '\u{aa31}'..='\u{aa32}'
                | '\u{aa35}'..='\u{aa36}' | '\u{aa43}' | '\u{aa4c}'
                | '\u{aa7c}'
                | '\u{aab0}' | '\u{aab2}'..='\u{aab4}' | '\u{aab7}'..='\u{aab8}'
                | '\u{aabe}'..='\u{aabf}' | '\u{aac1}'
                | '\u{aaec}'..='\u{aaed}' | '\u{aaf6}'
                | '\u{abe5}' | '\u{abe8}' | '\u{abed}'
                | '\u{fb1e}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{fe20}'..='\u{fe2f}')
        };
        let mut i = 0;
        while i < folded.len() {
            if is_combining(folded[i]) {
                let start = i;
                while i < folded.len() && is_combining(folded[i]) {
                    i += 1;
                }
                // Stable sort by class only: marks of one class
                // keep their order (a+acute+grave is not
                // a+grave+acute), different classes reorder
                // into canonical order.
                folded[start..i].sort_by_key(|&c| class(c));
            } else {
                i += 1;
            }
        }
        out.extend(folded);
    }
    out
}

/// If `name` lies inside directory `dir_name` under the
/// destination fold (case/normalization/trailing-dot
/// equivalence, `./` spelling noise), the suffix path below
/// the directory, in `name`'s own spelling. Edit delete/
/// rename subtree expansion and the agent's deleted-set
/// exemption share this so `Docs/` owns `docs/a.txt`
/// exactly as extraction destinations collide.
pub(crate) fn subtree_suffix(dir_name: &str, name: &str) -> Option<String> {
    // A `..` component (including Windows-stripped
    // spellings `.. ` / `...`) escapes whatever prefix
    // precedes it: `docs/../evil.txt` is not inside
    // `docs/`, and deleting/renaming the folder must not
    // silently delete or re-root it. Such names are
    // unsafe destinations judged elsewhere; here they
    // are simply not owned by any subtree.
    fn has_dotdot(n: &str) -> bool {
        // Small-form/dot-leader spellings and Unicode-space
        // edges are the same traversal component. Fast
        // path: plain ASCII names judge without allocating
        // (subtree expansion calls this per entry).
        if n.is_ascii() {
            return n.split(['/', '\\']).any(|c| {
                let c = c.trim_end_matches(' ');
                c == ".." || (c.starts_with("..") && c[2..].bytes().all(|b| b == b'.' || b == b' '))
            });
        }
        let normalized: String = n
            .chars()
            .flat_map(|c| match c {
                '\u{ff0f}' | '\u{ff3c}' | '\u{fe68}' => "/".chars().collect::<Vec<_>>(),
                '\u{ff0e}' | '\u{fe52}' | '\u{2024}' => ".".chars().collect(),
                '\u{2025}' => "..".chars().collect(),
                _ => vec![c],
            })
            .collect();
        normalized.split(['/', '\\']).any(|c| {
            let c = c.trim_end_matches(|ch: char| {
                ch == ' '
                    || matches!(
                        ch,
                        '\u{00a0}' | '\u{1680}' | '\u{2000}'
                            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                    )
            });
            c == ".." || (c.starts_with("..") && c[2..].bytes().all(|b| b == b'.' || b == b' '))
        })
    }
    if has_dotdot(dir_name) || has_dotdot(name) {
        return None;
    }
    // Fast path: clean literal prefix (the common shape).
    // The component walk below allocates two vectors and
    // folds every component; over a 20k-entry subtree
    // renamed by several ancestors that was quadratic
    // allocation, not judging.
    let dir_trim = dir_name.trim_end_matches('/');
    if !dir_trim.is_empty()
        && dir_trim != "."
        && !dir_trim.contains('\\')
        && !dir_trim.contains("//")
        && !dir_trim.contains("/./")
        && !dir_trim.starts_with("./")
        && !dir_trim.ends_with("/.")
    {
        if let Some(rest) = name
            .strip_prefix(dir_trim)
            .and_then(|r| r.strip_prefix('/'))
        {
            let rest = rest.trim_end_matches('/');
            if !rest.is_empty()
                && rest != "."
                && !rest.contains('\\')
                && !rest.contains("//")
                && !rest.contains("/./")
                && !rest.starts_with("./")
                && !rest.ends_with("/.")
            {
                return Some(rest.to_string());
            }
            if rest.is_empty() {
                return None;
            }
            // Noisy remainder: fall through to component walk.
        }
    }
    fn comps(n: &str) -> Vec<&str> {
        n.split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != ".")
            .collect()
    }
    let dir = comps(dir_name);
    let entry = comps(name);
    if dir.is_empty() {
        // The payload-root placeholder (`./`) owns no
        // subtree: deleting/renaming it must not delete or
        // re-root every entry in the archive.
        return None;
    }
    if entry.len() <= dir.len() {
        return None;
    }
    let owns = dir
        .iter()
        .zip(entry.iter())
        .all(|(d, e)| d == e || destination_fold(d) == destination_fold(e));
    owns.then(|| entry[dir.len()..].join("/"))
}

/// Archive-looking entry name (by extension only; content is
/// not inspected, so this is a hint, never a verdict).
pub fn looks_like_nested_archive(name: &str) -> bool {
    // Windows strips trailing dots/spaces from the final
    // component: `inner.zip.` extracts as `inner.zip`.
    let name = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    // Judge the destination fold: fullwidth/small-form
    // dot and letters, ADS suffixes, and case spellings
    // of an archive extension are that extension.
    let lower = destination_fold(name);
    const EXTS: &[&str] = &[
        ".zip",
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".txz",
        ".tar.bz2",
        ".tbz2",
        ".tar.zst",
        ".tar.zstd",
        ".tar.lz4",
        ".7z",
        ".rar",
        ".gz",
        ".xz",
        ".bz2",
        ".zst",
        ".zstd",
        ".lzma",
        ".iso",
        ".deb",
        ".cpio",
        ".cab",
        ".rpm",
        ".lz4",
        ".jar",
        ".war",
        ".apk",
        ".ear",
        ".epub",
        ".dmg",
        ".img",
        ".whl",
        ".nupkg",
        ".crate",
        ".gem",
        ".msi",
        ".xar",
        ".wim",
        ".ova",
        ".tbz",
        ".tlz",
        ".cbz",
        ".cbr",
        ".cb7",
        ".zstd",
        ".ear",
        ".tar.br",
        ".docx",
        ".zipx",
        ".ipa",
        ".vsix",
        ".crx",
        ".xpi",
        ".appimage",
        ".qcow2",
        ".tzst",
        ".tlz4",
        ".tar.lzma",
        ".br",
        ".zpaq",
        ".ace",
        ".arj",
        ".lzh",
        ".sitx",
        ".vhdx",
        ".vmdk",
        ".vdi",
        ".ovf",
        ".snupkg",
        ".appx",
        ".msix",
        ".xapk",
        ".apks",
        ".egg",
        ".conda",
        ".flatpak",
        ".snap",
        ".pkg",
        ".xip",
        ".esd",
        ".squashfs",
        ".box",
        ".tar.zstd",
        ".xlsx",
        ".pptx",
        ".odt",
        ".ods",
        ".odp",
        ".vsdx",
        ".ipsw",
        ".aab",
        ".appxbundle",
        ".msixbundle",
        ".apkg",
        ".3mf",
        ".usdz",
        ".kmz",
        ".lha",
        ".vhd",
        ".qcow",
        ".tar.z",
        ".tar.lzo",
        ".cbt",
        ".swm",
        ".msp",
        ".udeb",
        ".ipk",
        ".srpm",
        ".aar",
        ".nar",
        ".mar",
        ".cbz",
        ".lzo",
        ".lz",
        ".apkm",
        ".xlsm",
        ".docm",
        ".pptm",
        ".odg",
        ".xps",
        ".toast",
        ".cdr",
        ".nrg",
        ".mdf",
        ".par2",
        ".sar",
        ".har",
        ".alz",
        ".arc",
        ".pak",
        ".unitypackage",
        ".sparseimage",
        ".z",
        ".zz",
        ".shar",
        ".erofs",
        ".cramfs",
        ".sparsebundle",
        ".vbox",
        ".ffu",
        ".obb",
        ".mds",
        ".daa",
        ".isz",
        ".uif",
        ".b5t",
        ".pdi",
        ".ccd",
        ".initrd",
        ".sif",
        ".oci",
        ".rev",
        ".swu",
        ".raucb",
        ".tibx",
        ".phar",
        ".hpi",
        ".warc",
        ".zim",
        ".dar",
        ".kgb",
        ".b1",
        ".sz",
        ".sfs",
        ".opk",
        ".maff",
        ".webarchive",
        ".hdd",
        ".ima",
        ".flp",
    ];
    if EXTS.iter().any(|e| lower.ends_with(e)) {
        return true;
    }
    // A split fragment of an archive (`inner.zip.001`,
    // `inner.z01`, `inner.r00`) is nested-archive shaped
    // too: strip the volume suffix and judge the stem.
    if let Some((stem, digits)) = lower.rsplit_once('.') {
        if digits.len() >= 2
            && digits.bytes().all(|b| b.is_ascii_digit())
            && EXTS.iter().any(|e| stem.ends_with(e))
        {
            return true;
        }
        if (3..=4).contains(&digits.len())
            && (digits.starts_with('z') || digits.starts_with('r'))
            && digits[1..].bytes().all(|b| b.is_ascii_digit())
            && !stem.is_empty()
        {
            return true;
        }
        // `inner.zip.part1`: strip the part suffix and
        // judge the stem's extension.
        if let Some(num) = digits.strip_prefix("part") {
            if !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && EXTS.iter().any(|e| stem.ends_with(e))
            {
                return true;
            }
        }
    }
    false
}

/// Retained cap for each health problem list.
pub(crate) const MAX_HEALTH_LIST: usize = 128;

fn push_health(list: &mut Vec<String>, truncated: &mut bool, name: String) {
    if list.len() < MAX_HEALTH_LIST {
        list.push(name);
    } else {
        *truncated = true;
    }
}

pub fn analyze_listing(entries: &[EntryView]) -> ListingHealth {
    let mut h = ListingHealth::default();
    let mut exact: std::collections::HashMap<&str, (usize, bool)> =
        std::collections::HashMap::new();
    let mut folded: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut folded_seen: HashSet<&str> = HashSet::new();
    // Per-name verdict cache: repeating a 4 KB deep name
    // must not re-fold/re-classify it per entry.
    let mut verdicts: std::collections::HashMap<&str, (bool, bool, bool, bool)> =
        std::collections::HashMap::new();
    let mut known_unpacked: u64 = 0;
    for e in entries {
        let key = e.name.trim_end_matches('/');
        let slot = exact.entry(key).or_insert((0, true));
        slot.0 += 1;
        slot.1 = slot.1 && e.is_dir && !e.dir_carries_payload();
        // Collision fold is destination-equivalence + case:
        // `./a`, `a//b`-style spellings and `A` all denote the
        // destination `a`/`a/b` (see `destination_key`), so
        // distinct spellings of one destination land in one
        // collision group even though they are not exact
        // duplicates. HashSet membership, not a linear scan
        // of the group: an archive of case-variants of one
        // name (a/A combos) must not make analysis quadratic.
        if folded_seen.insert(key) {
            let fold = destination_fold(&e.name);
            folded.entry(fold).or_default().push(key.to_string());
        }
        let (canonical_empty, unsafe_name, windows_hostile, nested) =
            *verdicts.entry(e.name.as_str()).or_insert_with(|| {
                let canonical = destination_key(&e.name);
                (
                    canonical.is_empty(),
                    e.name.contains('\\') || unsafe_entry_name(&e.name),
                    windows_hostile_name(&canonical),
                    looks_like_nested_archive(&canonical),
                )
            });
        // A root directory entry (`./`, the payload root in
        // real RPM/DEB packages) is benign; a file keying to
        // the root is not a name at all.
        let root_dir = e.is_dir && crate::analysis::is_payload_root(&e.name);
        // A file named like a folder (`a.txt/.`, `a.txt/`)
        // is refused by create preflight; health must not
        // call it clean either.
        let folder_shaped_file = !e.is_dir
            && (e.name.ends_with(['/', '\\'])
                || e.name
                    .rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|last| last == "."));
        if folder_shaped_file {
            push_health(&mut h.unsafe_names, &mut h.lists_truncated, e.name.clone());
        } else if !root_dir && (canonical_empty || unsafe_name) {
            push_health(&mut h.unsafe_names, &mut h.lists_truncated, e.name.clone());
        } else if !root_dir && windows_hostile {
            push_health(
                &mut h.windows_hostile,
                &mut h.lists_truncated,
                e.name.clone(),
            );
        }
        // Declared totals/largest/savings describe regular
        // files only, as the listing summary judges: link
        // and special declared sizes are not file bytes.
        let regular_file = !e.is_dir && !e.is_refused_kind();
        if regular_file && nested {
            push_health(
                &mut h.nested_archives,
                &mut h.lists_truncated,
                e.name.clone(),
            );
        }
        if regular_file && ratio_budget_refuses(e.size, e.packed_size) {
            push_health(&mut h.extreme_ratio, &mut h.lists_truncated, e.name.clone());
        }
        if e.is_link || e.link_kind.is_some() || e.link_target.is_some() {
            h.links += 1;
            if e.link_escape().is_some_and(LinkEscape::escapes) {
                push_health(
                    &mut h.escaping_links,
                    &mut h.lists_truncated,
                    e.name.clone(),
                );
            }
        }
        if e.special.is_some() {
            h.special += 1;
        }
        if e.split {
            h.split += 1;
        }
        if e.encryption == Encryption::Yes {
            h.encrypted += 1;
        }
        if matches!(e.encryption, Encryption::Unknown(_)) {
            h.unknown_encryption += 1;
        }
        if e.is_dir {
            h.directories += 1;
            if e.dir_carries_payload() {
                push_health(
                    &mut h.dirs_with_data,
                    &mut h.lists_truncated,
                    e.name.clone(),
                );
            }
            continue;
        }
        if e.is_refused_kind() {
            continue;
        }
        h.files += 1;
        h.total_unpacked = h.total_unpacked.saturating_add(e.size);
        if e.size == 0 {
            h.empty_files += 1;
        }
        match e.packed_size {
            Some(p) => {
                h.total_packed_known = h.total_packed_known.saturating_add(p);
                known_unpacked = known_unpacked.saturating_add(e.size);
            }
            None => h.packed_unknown += 1,
        }
        // Bounded top-5: never materialize/sort every name.
        let cand = (e.name.clone(), e.size);
        let pos = h
            .largest
            .iter()
            .position(|x| cand.1 > x.1 || (cand.1 == x.1 && cand.0 < x.0));
        match pos {
            Some(i) => {
                h.largest.insert(i, cand);
                h.largest.truncate(5);
            }
            None if h.largest.len() < 5 => h.largest.push(cand),
            None => {}
        }
    }
    // Duplicate directory entries (routine tar shape)
    // dedupe everywhere else; health agrees.
    let dir_only_keys: HashSet<&str> = exact
        .iter()
        .filter(|(_, (_, all_dirs))| *all_dirs)
        .map(|(name, _)| *name)
        .collect();
    h.duplicate_names = exact
        .into_iter()
        .filter(|(_, (n, all_dirs))| *n > 1 && !all_dirs)
        .map(|(name, _)| name.to_string())
        .collect();
    h.duplicate_names.sort();
    if h.duplicate_names.len() > MAX_HEALTH_LIST {
        h.duplicate_names.truncate(MAX_HEALTH_LIST);
        h.lists_truncated = true;
    }
    h.case_collisions = folded
        .into_values()
        .filter(|g| g.len() > 1)
        // Spelling variants of one payload-free folder
        // (`a/` + `a/./`) dedupe like exact duplicate
        // dirs; they are not a case collision. A file
        // or a differently-cased folder in the group
        // still collides.
        .filter(|g| {
            let key0 = destination_key(&g[0]);
            !(g.iter().all(|name| destination_key(name) == key0)
                && g.iter().all(|name| dir_only_keys.contains(name.as_str())))
        })
        .collect();
    for group in &mut h.case_collisions {
        if group.len() > MAX_HEALTH_LIST {
            group.truncate(MAX_HEALTH_LIST);
            h.lists_truncated = true;
        }
    }
    if h.case_collisions.len() > MAX_HEALTH_LIST {
        h.case_collisions.truncate(MAX_HEALTH_LIST);
        h.lists_truncated = true;
    }
    // File-is-parent on the destination fold, so `Docs` file
    // + `docs/a.txt` (one destination tree on Windows/macOS)
    // is named here exactly as extraction refuses it.
    {
        let file_folds: HashSet<String> = entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
            .map(|e| e.name.as_str())
            .collect::<HashSet<_>>()
            .into_iter()
            .map(destination_fold)
            .collect();
        let mut reported: HashSet<String> = HashSet::new();
        for e in entries {
            // Over-long names are already unsafe-flagged;
            // hashing every ancestor prefix was quadratic.
            if e.name.len() > 4096
                || e.name.bytes().filter(|&b| b == b'/' || b == b'\\').count() > 64
            {
                continue; // depth alone is already unsafe
            }
            let fold = destination_fold(&e.name);
            let mut ancestor = fold.as_str();
            while let Some((parent, _)) = ancestor.rsplit_once('/') {
                if file_folds.contains(parent) && reported.insert(parent.to_string()) {
                    push_health(
                        &mut h.file_is_parent,
                        &mut h.lists_truncated,
                        parent.to_string(),
                    );
                }
                ancestor = parent;
            }
        }
    }
    // Aggregate budget: entry count, total unpacked, and —
    // when every packed size is known — the aggregate ratio.
    // Per-entry allowance laundering (many 1 MiB entries at
    // 1000:1) is exactly the shape extraction's whole-archive
    // check refuses; health must not call it clean.
    {
        let limits = crate::extraction_limits();
        h.aggregate_over_budget = entries.len() > crate::MAX_LISTED_ENTRIES
            || h.total_unpacked > limits.max_total_bytes
            || (h.packed_unknown == 0
                && ratio_budget_refuses(h.total_unpacked, Some(h.total_packed_known)));
        h.aggregate_ratio_unknown =
            h.packed_unknown > 0 && h.total_unpacked > limits.ratio_allowance_bytes;
    }
    if known_unpacked > 0 {
        h.savings_ratio = Some(1.0 - h.total_packed_known as f64 / known_unpacked as f64);
    }
    h
}

// ---------------------------------------------------------- create

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateProblem {
    Empty,
    UnsafeName(String),
    DuplicateName(String),
    CaseCollision(String, String),
    FileIsParent(String),
    /// CON/PRN/AUX/NUL/COM1-9/LPT1-9, or a component ending in a
    /// dot or space: Windows strips/rejects these, so an archive
    /// that is fine on Linux breaks on extraction there.
    WindowsHostile(String),
    /// A directory item carrying data every writer would drop.
    DirWithData(String),
    /// A file item named like a folder (`folder/`): ZIP/7z
    /// would store it as a directory and drop/flip its kind.
    FolderShapedFile(String),
    /// More items than the writer's in-memory cap.
    TooManyItems,
    /// Total bytes over the writer's in-memory cap.
    TooLarge,
    /// Further problems past the retained cap, counted so the
    /// truncation is stated, never silent. A hostile create
    /// set must not make the problem list (or its summary) a
    /// flood; the verdict is unchanged.
    Truncated(usize),
}

impl std::fmt::Display for CreateProblem {
    // Names are archive/caller-controlled: one bounded
    // line, never a forged extra line or a flood.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "nothing to archive"),
            Self::UnsafeName(n) => {
                write!(f, "unsafe entry name: {}", crate::sanitize_metadata_line(n))
            }
            Self::DuplicateName(n) => write!(
                f,
                "duplicate entry name: {}",
                crate::sanitize_metadata_line(n)
            ),
            Self::CaseCollision(a, b) => {
                write!(
                    f,
                    "names collide on case-insensitive filesystems: {} / {}",
                    crate::sanitize_metadata_line(a),
                    crate::sanitize_metadata_line(b)
                )
            }
            Self::FileIsParent(n) => {
                write!(
                    f,
                    "{} is both a file and a parent directory",
                    crate::sanitize_metadata_line(n)
                )
            }
            Self::WindowsHostile(n) => {
                write!(
                    f,
                    "name Windows cannot extract as-is: {}",
                    crate::sanitize_metadata_line(n)
                )
            }
            Self::DirWithData(n) => {
                write!(
                    f,
                    "folder {} carries data that would be dropped",
                    crate::sanitize_metadata_line(n)
                )
            }
            Self::FolderShapedFile(n) => {
                write!(
                    f,
                    "file {} is named like a folder",
                    crate::sanitize_metadata_line(n)
                )
            }
            Self::TooManyItems => write!(
                f,
                "more than {} items for one archive",
                crate::MAX_CREATE_ITEMS
            ),
            Self::TooLarge => write!(
                f,
                "items exceed the {} in-memory create limit",
                crate::format_size(crate::MAX_CREATE_BYTES)
            ),
            Self::Truncated(n) => {
                write!(f, "... and {} more problem(s) (truncated)", (*n).max(1))
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreatePreflight {
    pub files: usize,
    pub directories: usize,
    pub total_bytes: u64,
    pub problems: Vec<CreateProblem>,
}

impl CreatePreflight {
    pub fn is_ready(&self) -> bool {
        // Default/forged preflight examined nothing, and an
        // over-cap or internally inconsistent one is not
        // ready however empty its problem list claims to be.
        self.problems.is_empty()
            && self
                .files
                .checked_add(self.directories)
                .is_some_and(|n| n > 0 && n <= crate::MAX_CREATE_ITEMS)
            && self.total_bytes <= crate::MAX_CREATE_BYTES
            // total_bytes accumulates from files only: a
            // folder-only preflight quoting bytes is forged.
            && (self.files > 0 || self.total_bytes == 0)
    }
    pub fn summary(&self) -> String {
        if self.is_ready() {
            format!(
                "Ready: {} file(s), {} folder(s), {}",
                self.files,
                self.directories,
                format_size(self.total_bytes)
            )
        } else if self.problems.is_empty() {
            // Forged/over-cap with no recorded problem:
            // state the reason instead of a bare colon.
            let reason = if self.total_bytes > crate::MAX_CREATE_BYTES {
                "items exceed the in-memory create limit"
            } else if self
                .files
                .checked_add(self.directories)
                .is_none_or(|n| n > crate::MAX_CREATE_ITEMS)
            {
                "more items than one archive may hold"
            } else {
                "nothing to archive"
            };
            format!("Not ready: {reason}")
        } else {
            // Bounded however long the forged problem
            // list is; the tail is counted.
            const SHOWN: usize = 8;
            let mut parts: Vec<String> = self
                .problems
                .iter()
                .take(SHOWN)
                .map(|p| p.to_string())
                .collect();
            // A Truncated(n) marker stands for n suppressed
            // problems, not one: count it as n in the tail.
            // Saturating: forged Truncated counts must
            // not overflow, and Truncated(0) still stands
            // for a (forged) suppressed-problem claim,
            // never "0 more".
            let total: usize = self
                .problems
                .iter()
                .map(|p| match p {
                    CreateProblem::Truncated(n) => (*n).max(1),
                    _ => 1,
                })
                .fold(0usize, |acc, n| acc.saturating_add(n));
            if total > SHOWN {
                parts.push(format!("... and {} more problem(s)", total - SHOWN));
            }
            format!("Not ready: {}", parts.join("; "))
        }
    }
}

/// Windows-hostile name check (see `CreateProblem::WindowsHostile`),
/// shared with the strict audit so both judge identically.
pub(crate) fn windows_hostile_name(name: &str) -> bool {
    const RESERVED: [&str; 32] = [
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM0",
        "LPT0",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        // Console device names and superscript-digit serial/
        // printer aliases Windows also reserves.
        "CONIN$",
        "CONOUT$",
        "COM\u{00b9}",
        "COM\u{00b2}",
        "COM\u{00b3}",
        "LPT\u{00b9}",
        "LPT\u{00b2}",
        "LPT\u{00b3}",
    ];
    // Backslash is a separator on Windows, so judge both
    // spellings; a reserved name smuggled as `dir\\CON.txt`
    // is the same device file there. Empty and `.`
    // components are normalization noise (`./usr/bin`, the
    // normal RPM/DEB payload spelling, `a//b`), not
    // trailing-dot hostility — judging them made every
    // package payload Windows-hostile. A name with no real
    // component at all (`.`, `./`) is hostile here; callers
    // that know it is a root directory entry exempt it.
    let mut any_real = false;
    // Small-form/fullwidth separators split components
    // exactly as ASCII ones do in normalizing toolchains.
    let name_owned: std::borrow::Cow<'_, str> =
        if name.contains(['\u{ff0f}', '\u{ff3c}', '\u{fe68}']) {
            std::borrow::Cow::Owned(
                name.chars()
                    .map(|c| match c {
                        '\u{ff0f}' | '\u{ff3c}' | '\u{fe68}' => '/',
                        _ => c,
                    })
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(name)
        };
    let name = name_owned.as_ref();
    let hostile = name
        .split(['/', '\\'])
        .filter(|comp| !comp.is_empty() && *comp != ".")
        .enumerate()
        .any(|(index, comp)| {
            any_real = true;
            // Fullwidth spellings are the reserved/illegal
            // names other toolchains normalize them to, and
            // Unicode spaces at a component edge are the
            // trailing-space disguise in another alphabet.
            let unicode_space = |c: char| {
                matches!(
                    c,
                    '\u{00a0}' | '\u{1680}' | '\u{2000}'
                        ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                )
            };
            // Compatibility spellings (fullwidth, math
            // alphanumeric, small forms, homoglyph
            // skeleton) are the reserved/illegal names
            // they render as.
            let mixed_homoglyph = !comp.is_ascii()
                && comp.chars().any(|c| c.is_ascii_alphabetic())
                && comp.chars().any(|c| confusable_latin(c).is_some());
            let normalized: std::borrow::Cow<'_, str> = if comp.is_ascii() {
                std::borrow::Cow::Borrowed(comp)
            } else {
                let mut folded = String::new();
                for c in comp.chars() {
                    if !compatibility_fold_char(c, &mut folded) {
                        folded.push(c);
                    }
                }
                std::borrow::Cow::Owned(folded)
            };
            let comp = normalized.as_ref();
            let stem = comp.split('.').next().unwrap_or(comp);
            // Windows also strips trailing dots/spaces before the
            // reserved-name check ("CON .txt", "CON. ");
            // Unicode spaces inside the stem are the same
            // disguise ("CON\u{a0}.txt").
            let stem = stem.trim_end_matches(|c: char| c == '.' || c == ' ' || unicode_space(c));
            // (mixed_homoglyph judged on the raw component
            // above, before the skeleton fold erases it.)
            (stem.len() <= 8 && RESERVED.contains(&stem.to_ascii_uppercase().as_str()))
                // Windows planting names: a desktop.ini /
                // autorun.inf payload or a recycle-bin /
                // system-volume subtree is not a plain file
                // name however extractable it reads.
                || matches!(
                    comp.trim_end_matches(['.', ' '])
                        .to_ascii_lowercase()
                        .as_str(),
                    "desktop.ini"
                        | "autorun.inf"
                        | "thumbs.db"
                        | "ehthumbs.db"
                        | "ehthumbs_vista.db"
                        | ".ds_store"
                )
                || matches!(
                    comp.trim_end_matches(['.', ' '])
                        .to_ascii_lowercase()
                        .as_str(),
                    "$recycle.bin"
                        | "system volume information"
                        | "$rmmetadata"
                        | "$txflog"
                        | "$txf"
                )
                // NTFS metadata files and Windows setup
                // planting directories at the root.
                || (index == 0
                    && matches!(
                        comp.trim_end_matches(['.', ' '])
                            .to_ascii_lowercase()
                            .as_str(),
                        "$mft"
                            | "$mftmirr"
                            | "$logfile"
                            | "$volume"
                            | "$attrdef"
                            | "$bitmap"
                            | "$boot"
                            | "$badclus"
                            | "$secure"
                            | "$upcase"
                            | "$extend"
                            | "$quota"
                            | "$objid"
                            | "$reparse"
                            | "recycler"
                            | "config.msi"
                            | "msocache"
                            | "pagefile.sys"
                            | "hiberfil.sys"
                            | "swapfile.sys"
                            | "bootmgr"
                            | "found.000"
                    ))
                || mixed_homoglyph
                || comp.len() > 255
                || comp.starts_with(' ')
                || comp.ends_with('.')
                || comp.ends_with(' ')
                || comp.starts_with(unicode_space)
                || comp.ends_with(unicode_space)
                || comp.chars().any(|c| {
                    matches!(
                        c,
                        '<' | '>'
                            | ':'
                            | '"'
                            | '|'
                            | '?'
                            | '*'
                            | '\u{ff1c}'
                            | '\u{ff1e}'
                            | '\u{ff1a}'
                            | '\u{ff02}'
                            | '\u{ff5c}'
                            | '\u{ff1f}'
                            | '\u{ff0a}'
                    ) || c.is_control()
                })
        });
    hostile || !any_real
}

pub fn preflight_create(items: &[CreateItem]) -> CreatePreflight {
    let mut pf = CreatePreflight::default();
    if items.is_empty() {
        pf.problems.push(CreateProblem::Empty);
        return pf;
    }
    if items.len() > crate::MAX_CREATE_ITEMS {
        // The writer refuses this set; the preflight the GUI
        // shows must not call it ready. Count and stop: name
        // judging an over-cap set is unbounded work for a
        // verdict that is already refusal.
        for item in items {
            if item.is_dir {
                pf.directories += 1;
            } else {
                pf.files += 1;
                pf.total_bytes = pf.total_bytes.saturating_add(item.data.len() as u64);
            }
        }
        pf.problems.push(CreateProblem::TooManyItems);
        return pf;
    }
    // Bounded problem retention (see CreateProblem::Truncated).
    let mut suppressed = 0usize;
    macro_rules! push_problem {
        ($problem:expr) => {
            if pf.problems.len() < 64 {
                pf.problems.push($problem);
            } else {
                suppressed += 1;
            }
        };
    }
    let mut total_name_bytes: u64 = 0;
    let mut exact: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    let mut reported_collisions: HashSet<String> = HashSet::new();
    let mut reported_duplicates: HashSet<String> = HashSet::new();
    let mut file_names: Vec<String> = Vec::new();
    let mut item_folds: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        total_name_bytes = total_name_bytes.saturating_add(item.archive_name.len() as u64);
        // Destination-equivalence key (see `destination_key`):
        // `./a.txt` and `a.txt` are one destination.
        let key = destination_key(&item.archive_name);
        let root_dir = item.is_dir && is_payload_root(&item.archive_name);
        if !item.is_dir
            && (item.archive_name.ends_with(['/', '\\'])
                || item
                    .archive_name
                    .rsplit(['/', '\\'])
                    .next()
                    .is_some_and(|last| last == "."))
        {
            push_problem!(CreateProblem::FolderShapedFile(item.archive_name.clone()));
        }
        if !root_dir
            && (key.is_empty()
                || item.archive_name.contains('\\')
                || unsafe_entry_name(&item.archive_name))
        {
            push_problem!(CreateProblem::UnsafeName(item.archive_name.clone()));
        } else if !root_dir && windows_hostile_name(&key) {
            push_problem!(CreateProblem::WindowsHostile(item.archive_name.clone()));
        }
        // Duplicate payload-free directory items dedupe
        // like every other surface; a duplicate involving
        // a file (or a data-carrying folder) still refuses.
        let slot = exact.entry(key.clone()).or_insert((0, true));
        slot.0 += 1;
        slot.1 = slot.1 && item.is_dir && item.data.is_empty();
        if slot.0 >= 2 && !slot.1 && reported_duplicates.insert(key.clone()) {
            push_problem!(CreateProblem::DuplicateName(key.clone()));
        }
        // One fold per item, reused for the collision map,
        // the file set, and ancestor judging below (this was
        // three folds per item at listing scale).
        let fold = destination_fold(&item.archive_name);
        match folded.get(&fold) {
            Some(prev) if *prev != key => {
                // One problem per colliding destination,
                // however many case variants follow.
                if reported_collisions.insert(fold.clone()) {
                    push_problem!(CreateProblem::CaseCollision(prev.clone(), key.clone()));
                }
            }
            _ => {
                folded.insert(fold.clone(), key.clone());
            }
        }
        item_folds.push(fold);
        if item
            .modified_unix
            .is_some_and(|t| !(-62_135_596_800..=253_402_300_799).contains(&t))
        {
            push_problem!(CreateProblem::UnsafeName(format!(
                "{} (modification time outside the representable range)",
                item.archive_name
            )));
        }
        if item.is_dir {
            pf.directories += 1;
            if !item.data.is_empty() {
                push_problem!(CreateProblem::DirWithData(item.archive_name.clone()));
            }
        } else {
            pf.files += 1;
            pf.total_bytes = pf.total_bytes.saturating_add(item.data.len() as u64);
            file_names.push(item_folds.last().cloned().unwrap_or_default());
        }
    }
    // Ancestor lookup in a set, not items x files: at the
    // 100k-item create cap the pairwise scan was ~10^10
    // comparisons on attacker-chosen names.
    let file_set: HashSet<&str> = file_names.iter().map(|f| f.as_str()).collect();
    let mut reported_parents: HashSet<String> = HashSet::new();
    for key in &item_folds {
        if key.len() > 4096 {
            continue; // already an unsafe-name problem
        }
        // Folded ancestors: `Docs` file + `docs/child` is
        // file-is-parent on case-insensitive filesystems,
        // and NFC/NFD spellings are one tree on APFS.
        if key.matches('/').count() > 64 {
            continue; // depth alone is already a problem
        }
        let mut ancestor = key.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if file_set.contains(parent) && reported_parents.insert(parent.to_string()) {
                push_problem!(CreateProblem::FileIsParent(parent.to_string()));
            }
            ancestor = parent;
        }
    }
    if pf.total_bytes > crate::MAX_CREATE_BYTES {
        push_problem!(CreateProblem::TooLarge);
    }
    // Aggregate name bytes: stored at least twice in ZIP
    // (local + central) and once per tar header block, so
    // an unbounded name total builds an archive larger
    // than open_bytes itself accepts, from empty items.
    if total_name_bytes > crate::MAX_CREATE_NAME_BYTES {
        push_problem!(CreateProblem::TooLarge);
    }
    if suppressed > 0 {
        pf.problems.push(CreateProblem::Truncated(suppressed));
    }
    pf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_archive, sample_archive, CreateFormat, CreateSpec};

    fn entry(name: &str, size: u64, packed: Option<u64>) -> EntryView {
        EntryView {
            index: 0,
            name: name.into(),
            size,
            packed_size: packed,
            is_dir: name.ends_with('/'),
            modified_unix: None,
            method: "Deflate".into(),
            encryption: Encryption::No,
            decryptable: false,
            is_link: false,
            link_kind: None,
            link_target: None,
            special: None,
            crc32: None,
            solid: false,
            split: false,
            detail: String::new(),
        }
    }

    #[test]
    fn sample_listing_is_clean_with_real_savings() {
        let doc = sample_archive();
        let h = analyze_listing(&doc.entries);
        assert!(h.is_clean(), "{}", h.summary());
        assert_eq!(h.files, doc.file_count());
        assert!(h.savings_ratio.unwrap() > 0.5);
        assert!(h.summary().contains("Clean"));
        assert!(!h.largest.is_empty());
    }

    #[test]
    fn health_flags_duplicates_case_unsafe_and_unknown_packed() {
        let mut link = entry("link", 0, None);
        link.is_link = true;
        let entries = vec![
            entry("Docs/Readme.txt", 100, Some(50)),
            entry("docs/README.txt", 100, Some(50)),
            entry("Docs/Readme.txt", 100, Some(50)),
            entry("../escape.txt", 10, Some(10)),
            entry("C:/abs.txt", 10, None),
            entry("empty.txt", 0, Some(2)),
            link,
        ];
        let h = analyze_listing(&entries);
        assert!(!h.is_clean());
        assert_eq!(h.duplicate_names, vec!["Docs/Readme.txt"]);
        assert_eq!(h.case_collisions.len(), 1);
        assert_eq!(h.unsafe_names.len(), 2);
        assert_eq!(
            h.packed_unknown, 1,
            "regular abs only: link packed bytes are not payload"
        );
        assert_eq!(h.empty_files, 1);
        assert_eq!(h.links, 1);
        assert!(h.summary().contains("unsafe"));
    }

    #[test]
    fn health_flags_nested_extreme_and_windows_hostile() {
        let entries = vec![
            entry("bundle/inner.tar.xz", 1000, Some(900)),
            entry("setup.iso", 5000, Some(5000)),
            entry("bomb.bin", 50 * 1024 * 1024, Some(1000)),
            entry("small-but-ratio.bin", 1024, Some(1)),
            entry("CON.txt", 10, Some(10)),
            entry("plain.txt", 10, Some(5)),
        ];
        let h = analyze_listing(&entries);
        assert_eq!(h.nested_archives.len(), 2);
        assert_eq!(h.extreme_ratio, vec!["bomb.bin"]);
        assert_eq!(h.windows_hostile, vec!["CON.txt"]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("nested"));
        assert!(looks_like_nested_archive("a/b.TGZ"));
        assert!(!looks_like_nested_archive("notes.txt"));
    }

    #[test]
    fn extreme_ratio_matches_the_extraction_budget_boundaries() {
        // The health flag and the bomb budget are one bound:
        // 16 MiB allowance, 100:1, packed zero included. (This
        // used to flag at 10 MiB via integer division and exempt
        // packed==0, so listing and extraction disagreed.)
        let mib = 1024 * 1024;
        let cases = [
            entry("at-allowance.bin", 16 * mib, Some(1)),
            entry("past-allowance.bin", 16 * mib + 1, Some(1)),
            entry("exactly-100x.bin", 20_000_000, Some(200_000)),
            entry("just-over-100x.bin", 20_000_001, Some(200_000)),
            entry("packed-zero.bin", 20 * mib, Some(0)),
            entry("packed-unknown.bin", 20 * mib, None),
            entry("dir/", 20 * mib, Some(0)),
        ];
        let h = analyze_listing(&cases);
        assert_eq!(
            h.extreme_ratio,
            vec![
                "past-allowance.bin",
                "just-over-100x.bin",
                "packed-zero.bin"
            ]
        );
    }

    fn item(name: &str, data: &[u8], is_dir: bool) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data: data.to_vec(),
            is_dir,
            modified_unix: None,
        }
    }

    #[test]
    fn create_preflight_catches_what_writer_must_refuse() {
        assert_eq!(preflight_create(&[]).problems, vec![CreateProblem::Empty]);
        let ok = preflight_create(&[item("a.txt", b"hi", false), item("dir", b"", true)]);
        assert!(ok.is_ready(), "{}", ok.summary());
        assert_eq!(ok.total_bytes, 2);

        let bad = preflight_create(&[
            item("Readme.txt", b"a", false),
            item("README.txt", b"b", false),
            item("CON.txt", b"c", false),
            item("trailing. ", b"d", false),
            item("parent", b"e", false),
            item("parent/child.txt", b"f", false),
            item("../evil", b"g", false),
        ]);
        assert!(!bad.is_ready());
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::CaseCollision(..))));
        assert_eq!(
            bad.problems
                .iter()
                .filter(|p| matches!(p, CreateProblem::WindowsHostile(_)))
                .count(),
            2
        );
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::FileIsParent(n) if n == "parent")));
        assert!(bad
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::UnsafeName(_))));

        // The writer itself refuses the same set (no GUI/writer drift).
        let spec = CreateSpec {
            format: CreateFormat::Zip,
            ..Default::default()
        };
        assert!(create_archive(spec, &[item("CON.txt", b"x", false)]).is_err());
        assert!(create_archive(
            spec,
            &[item("a.txt", b"x", false), item("A.txt", b"y", false)]
        )
        .is_err());
    }
}

#[cfg(test)]
mod chunk4_tests {
    use super::*;
    use crate::Encryption;

    fn entry(name: &str, size: u64) -> EntryView {
        EntryView {
            index: 0,
            name: name.into(),
            size,
            packed_size: Some(size),
            is_dir: name.ends_with('/'),
            modified_unix: None,
            method: "Stored".into(),
            encryption: Encryption::No,
            decryptable: false,
            is_link: false,
            link_kind: None,
            link_target: None,
            special: None,
            crc32: None,
            solid: false,
            split: false,
            detail: String::new(),
        }
    }

    #[test]
    fn unsafe_names_windows_stripped_traversal() {
        for name in [
            "a/.. /evil",
            "a/.. ./evil",
            ".. ",
            "a\\.. \\evil",
            "x\0y",
            "x\ty",
        ] {
            assert!(unsafe_entry_name(name), "{name:?}");
        }
        for name in ["a/b.txt", "a..b/c", ".hidden/x"] {
            assert!(!unsafe_entry_name(name), "{name:?}");
        }
        // Dot-only components are stripped to nothing/dot by
        // Windows normalization; refuse them as traversal-shaped.
        assert!(unsafe_entry_name(".../x"));
    }

    #[test]
    fn windows_hostile_backslash_and_reserved_variants() {
        let items = [
            ("dir\\CON.txt", true),
            ("COM0.txt", true),
            ("LPT0", true),
            ("CON .txt", true),
            ("a/b.txt", false),
        ];
        for (name, hostile) in items {
            let pf = preflight_create(&[CreateItem {
                archive_name: name.into(),
                data: vec![1],
                is_dir: false,
                modified_unix: None,
            }]);
            assert_eq!(!pf.is_ready(), hostile, "{name}: {}", pf.summary());
        }
    }

    #[test]
    fn preflight_dir_with_data_and_health_honesty() {
        let pf = preflight_create(&[CreateItem {
            archive_name: "dir".into(),
            data: b"dropped".to_vec(),
            is_dir: true,
            modified_unix: None,
        }]);
        assert!(pf
            .problems
            .iter()
            .any(|p| matches!(p, CreateProblem::DirWithData(_))));
        // Nested archives / encryption are not "clean".
        let h = analyze_listing(&[entry("inner.zip", 10)]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("nested"));
        let mut enc = entry("secret.txt", 10);
        enc.encryption = Encryption::Yes;
        let h = analyze_listing(&[enc]);
        assert!(!h.is_clean());
        assert!(h.summary().contains("password-protected"));
    }

    #[test]
    fn largest_top5_bounded_and_tie_ordered() {
        let entries: Vec<EntryView> = (0..1000)
            .map(|i| entry(&format!("f{i:04}.bin"), (i % 50) as u64))
            .collect();
        let h = analyze_listing(&entries);
        assert_eq!(h.largest.len(), 5);
        assert!(h.largest.iter().all(|(_, size)| *size == 49));
        let names: Vec<&str> = h.largest.iter().map(|(n, _)| n.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "ties ordered by name");
    }

    #[test]
    fn case_variant_flood_stays_one_group() {
        // 2^11 case variants of one name: analysis must not be
        // quadratic in the collision group.
        let entries: Vec<EntryView> = (0..2048u32)
            .map(|bits| {
                let name: String = "abcdefghijk"
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if bits & (1 << i) != 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        }
                    })
                    .collect();
                entry(&format!("{name}.txt"), 1)
            })
            .collect();
        let h = analyze_listing(&entries);
        assert_eq!(h.case_collisions.len(), 1);
        // Retained examples are capped; truncation is named,
        // never a silently shortened collision group.
        assert_eq!(h.case_collisions[0].len(), 128);
        assert!(h.lists_truncated);
    }
}
