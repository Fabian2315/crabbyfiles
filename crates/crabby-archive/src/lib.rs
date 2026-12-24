//! Crabby Archive — standalone archive manager model for the Crabby
//! suite. All container/codec work is delegated to `crabby-core`
//! (own ZIP/TAR/gzip/xz/bzip2/zstd/7z/RAR readers, ZIP/TAR/gzip/7z
//! writers, zip-slip-safe extraction); this crate is the app layer:
//! open/list model, selective extraction with preflight path-slip
//! protection, create-archive spec (format + compression level),
//! password-protection detection, integrity testing, and the
//! drag-and-drop queue.
//!
//! Honest capability notes (P1):
//! - Reading: ZIP, TAR, TAR.GZ, ar (.a), DEB/RPM packages
//!   (payload entries listed; scripts never executed,
//!   signatures reported unverified — see
//!   [`ArchiveDoc::package_lines`]), CAB (stored/MSZIP read;
//!   Quantum/LZX/continued list only), LZ4 (single-file or
//!   tar-wrapping), cpio (newc/odc),
//!   ISO 9660 (Joliet/Rock Ridge), gzip/xz/bzip2/zstd single-file or
//!   tar-wrapping streams, 7z (copy/LZMA/LZMA2/deflate/bzip2/delta),
//!   RAR5 stored/compressed and RAR4 stored plus
//!   unpack-version-29 compressed entries, solid chains and
//!   PPMd blocks included (standard VM delta/E8/E8E9/RGB/audio/
//!   Itanium filters run natively and custom VM programs run
//!   through a bounded interpreter subset, including dynamic
//!   new-block output, print as a no-op, and filter blocks
//!   overlapping one solid entry boundary (buffered and
//!   finalized from the next entry); older unpack
//!   versions list only), RAR5 AES-256 and
//!   RAR4 AES-128 encrypted entries (stored or compressed,
//!   solid included, decrypt-then-unpack) and encrypted
//!   headers decrypt with a password,
//!   including split-volume sets opened from disk: opening any
//!   `.partN.rar` / legacy `.rar`/`.rNN` volume loads the whole
//!   set from beside it (a missing volume errors naming the
//!   expected file), split stored and compressed entries
//!   reassemble and decode with CRC verification, and encrypted
//!   split entries reassemble, decrypt and unpack with a
//!   password.
//! - Writing: ZIP, TAR, TAR.GZ, TAR.XZ, TAR.BZ2 (own bzip2
//!   encoder in [`bzip2_write`]: RLE1/BWT/MTF/Huffman), TAR.XZ (own LZMA2/xz writer in
//!   core; Store emits uncompressed LZMA2 chunks inside a valid
//!   xz stream), and 7z (one solid folder, LZMA
//!   coder when compressing — core's own greedy LZMA1 encoder,
//!   Copy when that would not shrink it or at Store level; empty
//!   files/dirs via the format's empty-stream bits, per-file
//!   CRCs). Create items carry the
//!   source modification time (`modified_unix`, filled from disk
//!   by the queue expansion the GUI and agent share) into every
//!   writer: ZIP DOS date/time plus an Info-ZIP UT extra field,
//!   TAR/TAR.GZ mtime (pax when out of octal range), and the 7z
//!   MTime property. RAR writing is not offered: the
//!   format is proprietary and its compression is unpublished.
//! - Extraction restores each selected entry's stored
//!   modification time (files as written, explicit directories
//!   deepest-first after their children; skipped existing files
//!   and entries with no stored time are untouched). Stamps the
//!   platform/filesystem cannot store exactly are reported in
//!   [`ExtractReport::mtime_warnings`], never silently claimed.
//! - Compression levels are real effort tiers: `Store` stores,
//!   Fast/Normal/Maximum map to DEFLATE effort 1/6/9 (greedy /
//!   lazy+chain / lazy+deep-chain) for ZIP/TAR.GZ and to the
//!   LZMA dictionary cap for 7z; writers still store when coding
//!   would grow the data.
//! - Passwords: ZIP password decryption (traditional ZipCrypto
//!   and WinZip AES AE-1/AE-2, AES-128/192/256, stored/deflate)
//!   is implemented in core's [`zipcrypto`] (re-exported here),
//!   and 7z AES-256 decryption
//!   (coder `06F10701`, chained with Copy/Deflate/LZMA/LZMA2/
//!   bzip2/Delta folders, including AES-encrypted headers) in
//!   core's `sevenzip`; both are exposed through the same
//!   `*_with_password` methods, as is RAR5 AES-256 / RAR4
//!   AES-128 (stored and compressed entries, solid included,
//!   via decrypt-then-unpack, tweaked-CRC verification, encrypted
//!   headers, split volumes). Without a password, encrypted
//!   entries are flagged and refused for extract/test exactly
//!   as before, and a wrong password fails honestly (ZIP check
//!   byte / password-verification + HMAC + size + CRC; 7z has no
//!   verifier, so downstream coder/CRC failure reported as
//!   wrong-password-or-corrupt), never returning garbage. A
//!   header-encrypted 7z/RAR5/RAR4 cannot even list without the
//!   password:
//!   [`ArchiveDoc::open_bytes`] refuses it as password-required
//!   and [`ArchiveDoc::open_bytes_with_password`] opens it (the
//!   password is not retained in the doc; the read/test/extract
//!   methods take it again; a wrong RAR5 password is caught by
//!   its password check value, RAR4 has none so wrong-password
//!   is wrong-password-or-corrupt). ZIP strong
//!   encryption is still detection-only and refused with
//!   the reason. No
//!   encrypted writer is offered for any format: decryption is
//!   compatibility for existing archives
//!   only.
//!   ZIP detection reads the central
//!   directory general-purpose flag bit 0 (core's `ZipEntry` drops
//!   flags, so this crate parses that central-directory field
//!   itself; ZIP timestamps come from core's `ZipEntry`
//!   (UT extra field preferred over DOS date/time), so ZIP
//!   entries carry `modified_unix` like TAR/7z/RAR entries);
//!   RAR5/RAR4 use core's encryption flags and
//!   decryptable marking (solid encrypted RAR prompts like
//!   any decryptable entry); 7z
//!   listing now carries
//!   the real coder chain (LZMA2, Delta+LZMA, AES-256+...), exact
//!   packed size for non-solid folders, solid-folder marking and
//!   per-entry AES detection from core, so encrypted 7z entries
//!   list as password-protected instead of "unknown".

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub use crabby_core::archive::MtimeWarning;
use crabby_core::archive::{
    contained_join, create_contained_dir, detect_format, inflate_consumed_capped, list_zip,
    mtime_warning_summary, prepare_dest, read_archive_entry, read_zip_entry, safe_join,
    write_contained_file, ArchiveError, ExtractionBudget, ExtractionLimits, MtimeRestorer,
    ZipWriter,
};
use crabby_core::sevenzip::{SevenZipCoder, SevenZipWriter};

pub mod agent;
pub mod analysis;
pub mod bzip2_write;
#[cfg(test)]
mod corpus;
pub mod edit;
#[cfg(test)]
mod hostile;
#[cfg(test)]
#[allow(dead_code)]
mod i18n;
#[cfg(test)]
mod password_sweep;
#[cfg(test)]
mod proof;
#[cfg(test)]
mod proof10;
#[cfg(test)]
mod proof11;
#[cfg(test)]
mod proof12;
#[cfg(test)]
mod proof13;
#[cfg(test)]
mod proof14;
#[cfg(test)]
mod proof15;
#[cfg(test)]
mod proof16;
#[cfg(test)]
mod proof17;
#[cfg(test)]
mod proof18;
#[cfg(test)]
mod proof19;
#[cfg(test)]
mod proof2;
#[cfg(test)]
mod proof20;
#[cfg(test)]
mod proof21;
#[cfg(test)]
mod proof22;
#[cfg(test)]
mod proof23;
#[cfg(test)]
mod proof24;
#[cfg(test)]
mod proof25;
#[cfg(test)]
mod proof3;
#[cfg(test)]
mod proof4;
#[cfg(test)]
mod proof5;
#[cfg(test)]
mod proof6;
#[cfg(test)]
mod proof7;
#[cfg(test)]
mod proof8;
#[cfg(test)]
mod proof9;
pub use crabby_core::password_prompt;
pub mod probe;
pub mod strict;
pub use analysis::{
    analyze_listing, preflight_create, unsafe_entry_name, CreatePreflight, CreateProblem,
    ListingHealth,
};
pub use crabby_core::archive::ArchiveFormat;
use crabby_core::tar::{gzip_level, TarWriter};
pub use crabby_core::zipcrypto;
pub use crabby_core::zipcrypto::{decrypt_zip_entry, zip_entry_encryption, ZipEncryption};
pub use edit::{edit_spec_for, edited_name, EditOp, EditPlan, EditReport};
pub use probe::{probe_archive, ArchiveProbe};
pub use strict::{
    audit_archive_bytes, audit_create_items, audit_destinations, classify_entry_name,
    declared_totals, find_name_collisions, names_collide_windows, parse_pax_records, windows_fold,
    CollisionGroup, CreateAudit, DeclaredTotals, DestinationAudit, Finding, NameClass, Severity,
    StrictAudit,
};

pub type Result<T> = std::result::Result<T, ArchiveError>;

/// Hard cap on an archive opened from disk or bytes. Entries are
/// decoded from the retained bytes, so an unbounded read of a
/// planted multi-GB file is a memory DoS before any format
/// validation runs. Larger archives are refused with a clear
/// message instead of OOM-killing the app (streaming large
/// archives is a documented follow-up, not a silent promise).
pub const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
/// Cap on entries listed at open (matches core's extraction
/// entry budget): a hostile central directory cannot force an
/// unbounded listing allocation.
pub const MAX_LISTED_ENTRIES: usize = 100_000;
/// Create-queue expansion caps: the writer holds items in
/// memory, so queueing a whole disk must fail loudly, not OOM.
pub const MAX_CREATE_ITEMS: usize = 100_000;
pub const MAX_CREATE_BYTES: u64 = 512 * 1024 * 1024;
/// Cap on aggregate entry-name bytes in one create set:
/// names are stored at least twice in ZIP, so an unbounded
/// name total builds an archive open_bytes itself refuses.
pub const MAX_CREATE_NAME_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_CREATE_DEPTH: usize = 32;
/// Preview in-memory cap: preview decodes the whole entry to
/// classify a head, so entries declaring more than this are
/// refused with a named limit instead of being held in RAM.
/// Extraction-to-disk keeps its own (larger) budget; the agent
/// read cap (1 MiB) is unchanged.
pub const MAX_PREVIEW_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Prefs file bound for load and no-clobber save.
pub const MAX_PREFS_BYTES: u64 = 64 * 1024;

/// The one decompression-bomb budget every path shares, from
/// core: at most 100,000 entries and 10 GiB unpacked per
/// extraction, and no entry (or whole archive, where per-entry
/// packed sizes are not stored) may expand more than 100:1 —
/// with entries at or below the 16 MiB ratio allowance exempt,
/// because tiny files legitimately compress at extreme ratios.
/// Listing health (`analysis::analyze_listing`), read, preview,
/// integrity test, extract, and convert all judge ratio against
/// these same numbers via [`ratio_budget_refuses`] /
/// `ExtractionBudget`, so a listing can never call an entry
/// clean that extraction then refuses as a bomb, or vice versa.
/// The other caps are deliberately different because they bound
/// different things, and are named where they apply: archive
/// bytes held at open ([`MAX_ARCHIVE_BYTES`], 512 MiB), preview
/// decode ([`MAX_PREVIEW_ENTRY_BYTES`], 64 MiB — above the ratio
/// allowance, so a previewable entry can still be ratio-refused
/// and says so), agent content reads (1 MiB, `agent` module),
/// and create/convert in-memory totals ([`MAX_CREATE_BYTES`]).
pub fn extraction_limits() -> ExtractionLimits {
    ExtractionLimits::default()
}

/// Whether the shared bomb budget refuses one entry on ratio
/// alone: declared size past the ratio allowance and more than
/// `max_ratio` times its packed size. A packed size of zero
/// with a past-allowance declared size is a bomb by
/// construction (core's budget treats it the same way); unknown
/// packed size (`None`, solid folders) is judged by the
/// whole-archive ratio instead and never guessed here.
pub fn ratio_budget_refuses(size: u64, packed_size: Option<u64>) -> bool {
    let limits = extraction_limits();
    match packed_size {
        Some(packed) => {
            size > limits.ratio_allowance_bytes && size > packed.saturating_mul(limits.max_ratio)
        }
        None => false,
    }
}

/// Decode cap for a single-file wrapper stream (LZ4, gzip)
/// whose whole-archive ratio is judged after decoding:
/// decoding further than this can only produce bytes the
/// ratio budget then refuses (past the allowance and past
/// `max_ratio`:1), so cap *during* decode at exactly that
/// bound instead of allocating up to the 10 GiB total cap
/// to learn a stream is a bomb. Semantics are unchanged:
/// every stream that opened before still opens, and every
/// stream refused by ratio is still refused — earlier, and
/// with allocation proportional to the input.
pub(crate) fn wrapper_decode_cap(archive_len: u64) -> u64 {
    let limits = extraction_limits();
    limits
        .ratio_allowance_bytes
        .max(archive_len.saturating_mul(limits.max_ratio))
        .min(limits.max_total_bytes)
}

/// Declared uncompressed size of a wrapper stream, where
/// the format states it without decoding: zstd frame
/// content size / raw+RLE regenerated sum, xz index
/// uncompressed sizes. `None` when the format states
/// nothing (bzip2) or the header walk cannot establish a
/// total. A declared total past the wrapper decode cap is
/// a bomb by declaration: refuse before decoding instead
/// of allocating up to core's 4 GiB decoder cap to learn
/// the ratio budget refuses it (gzip/LZ4 already cap
/// during decode; xz/zstd decoders take no cap).
pub(crate) fn declared_uncompressed_size(kind: ArchiveKind, data: &[u8]) -> Option<u64> {
    match kind {
        ArchiveKind::Core(ArchiveFormat::Zstd) => {
            let mut pos = 0usize;
            let mut total: u64 = 0;
            let mut any = false;
            while pos + 4 <= data.len() {
                let magic = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
                    let size = data
                        .get(pos + 4..pos + 8)
                        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)?;
                    pos = pos.checked_add(8)?.checked_add(size)?;
                    continue;
                }
                if magic != 0xFD2F_B528 {
                    break;
                }
                let descriptor = *data.get(pos + 4)?;
                let fcs_flag = descriptor >> 6;
                let single_segment = descriptor & 0x20 != 0;
                let checksum = descriptor & 0x04 != 0;
                let dict_len = [0usize, 1, 2, 4][(descriptor & 0x03) as usize];
                let mut at = pos + 5;
                if !single_segment {
                    at += 1;
                }
                at += dict_len;
                let fcs_len = match fcs_flag {
                    0 => usize::from(single_segment),
                    1 => 2,
                    2 => 4,
                    _ => 8,
                };
                let mut content_size: Option<u64> = None;
                if fcs_len > 0 {
                    let bytes = data.get(at..at + fcs_len)?;
                    let mut value = 0u64;
                    for (i, b) in bytes.iter().enumerate() {
                        value |= (*b as u64) << (8 * i);
                    }
                    content_size = Some(if fcs_flag == 1 { value + 256 } else { value });
                }
                at += fcs_len;
                let mut regenerated: u64 = 0;
                let mut regenerated_known = true;
                loop {
                    let header = data.get(at..at + 3)?;
                    let value = u32::from_le_bytes([header[0], header[1], header[2], 0]);
                    let last = value & 1 != 0;
                    let block_type = (value >> 1) & 0x3;
                    let block_size = (value >> 3) as u64;
                    at += 3;
                    match block_type {
                        0 | 1 => regenerated = regenerated.saturating_add(block_size),
                        2 => regenerated_known = false,
                        _ => return None,
                    }
                    let carried = match block_type {
                        0 | 2 => block_size as usize,
                        _ => 1,
                    };
                    at = at.checked_add(carried).filter(|&e| e <= data.len())?;
                    if last {
                        break;
                    }
                }
                if checksum {
                    at += 4;
                }
                total = total.saturating_add(content_size.unwrap_or(0).max(if regenerated_known {
                    regenerated
                } else {
                    0
                }));
                any = true;
                pos = at;
            }
            any.then_some(total)
        }
        ArchiveKind::Core(ArchiveFormat::Xz) => {
            // Sum index uncompressed sizes over every
            // CRC-valid footer (concatenated streams).
            let mut total: u64 = 0;
            let mut any = false;
            if data.len() < 32 {
                return None;
            }
            for at in 12..=data.len() - 12 {
                if &data[at + 10..at + 12] != b"YZ"
                    || crate::strict::crc32(&data[at + 4..at + 10])
                        != u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
                {
                    continue;
                }
                let backward =
                    u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
                let index_size = (backward + 1) * 4;
                let Some(start) = at.checked_sub(index_size).filter(|&st| st >= 12) else {
                    continue;
                };
                if data[start] != 0
                    || crate::strict::crc32(&data[start..at - 4])
                        != u32::from_le_bytes(data[at - 4..at].try_into().unwrap())
                {
                    continue;
                }
                // Index: indicator, record count, then
                // (unpadded, uncompressed) VLI pairs.
                let mut pos = start + 1;
                let read_vli = |pos: &mut usize| -> Option<u64> {
                    let mut value: u64 = 0;
                    let mut shift = 0u32;
                    loop {
                        let byte = *data.get(*pos)?;
                        *pos += 1;
                        if shift >= 63 {
                            return None;
                        }
                        value |= ((byte & 0x7f) as u64) << shift;
                        shift += 7;
                        if byte & 0x80 == 0 {
                            return Some(value);
                        }
                    }
                };
                let Some(records) = read_vli(&mut pos) else {
                    continue;
                };
                let mut stream_total: u64 = 0;
                let mut ok = records <= 1_000_000;
                for _ in 0..records.min(1_000_000) {
                    if read_vli(&mut pos).is_none() {
                        ok = false;
                        break;
                    }
                    match read_vli(&mut pos) {
                        Some(uncompressed) => {
                            stream_total = stream_total.saturating_add(uncompressed)
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    total = total.saturating_add(stream_total);
                    any = true;
                }
            }
            any.then_some(total)
        }
        _ => None,
    }
}

/// Refuse a wrapper stream whose declared uncompressed
/// size already exceeds the ratio-bounded decode cap.
pub(crate) fn refuse_declared_bomb(kind: ArchiveKind, data: &[u8]) -> Result<()> {
    if let Some(declared) = declared_uncompressed_size(kind, data) {
        let cap = wrapper_decode_cap(data.len() as u64);
        if declared > cap {
            return Err(ArchiveError::LimitExceeded(format!(
                "declared uncompressed size {declared} exceeds the decompression ratio budget for {} archive byte(s); refusing before decoding",
                data.len()
            )));
        }
    }
    Ok(())
}

/// Invisible format characters: bidi/zero-width controls,
/// tag characters, deprecated format controls, soft hyphen,
/// combining grapheme joiner, Hangul fillers, and
/// interlinear annotation anchors. One shared set for name
/// judging, metadata sanitizing, preview text
/// classification, and output naming — a name differing
/// from another only by one of these is a visual spoof,
/// and a metadata line carrying one smuggles text.
pub fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{06dd}'
        | '\u{2800}' | '\u{302e}' | '\u{302f}'
        | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{e0100}'..='\u{e01ef}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}'
        | '\u{13430}'..='\u{1343f}'
        // Arabic/Syriac/Brahmi format controls (Cf,
        // default-ignorable) the set above did not reach.
        | '\u{0600}'..='\u{0605}' | '\u{070f}'
        | '\u{0890}' | '\u{0891}' | '\u{08e2}'
        | '\u{110bd}' | '\u{110cd}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        // The whole tag block is default-ignorable, not
        // only the assigned language-tag range.
        | '\u{e0000}'..='\u{e0fff}'
        // Noncharacters: FDD0-FDEF and the last two code
        // points of every plane render as nothing (or as
        // replacement glyphs) and launder names exactly
        // like format controls.
        | '\u{fdd0}'..='\u{fdef}')
        || (c as u32) & 0xffff >= 0xfffe
}

/// One line of archive-controlled metadata, made safe to
/// show as one line: control characters (newlines, terminal
/// escapes) and bidi/zero-width format controls become `?`,
/// so a hostile package field cannot forge extra
/// package/probe lines (a fake "Signatures verified" line)
/// or repaint the terminal, and length is capped so a
/// 256 KiB control field cannot flood the inspect dialog
/// or the agent facade. Truncation is marked, never silent.
pub(crate) fn sanitize_metadata_line(text: &str) -> String {
    const MAX_CHARS: usize = 512;
    let mut out: String = text
        .chars()
        .map(|c| {
            if c.is_control() || is_invisible_format(c) {
                '?'
            } else {
                c
            }
        })
        .take(MAX_CHARS)
        .collect();
    if text.chars().count() > MAX_CHARS {
        out.push_str("...[truncated]");
    }
    out
}

/// Cap a plan problem list: one problem per bad entry over
/// a 100k-entry hostile listing made megabyte summaries.
/// The verdict (not ready) is unchanged; the tail is counted,
/// never silently dropped.
pub(crate) fn cap_problems(problems: &mut Vec<String>) {
    const MAX_PROBLEMS: usize = 64;
    // Problems embed archive-controlled names: each is one
    // bounded line however long/hostile the name was.
    for problem in problems.iter_mut() {
        *problem = sanitize_metadata_line(problem);
    }
    if problems.len() > MAX_PROBLEMS {
        let more = problems.len() - MAX_PROBLEMS;
        problems.truncate(MAX_PROBLEMS);
        problems.push(format!("... and {more} more problem(s) (truncated)"));
    }
}

/// Join a plan problem list for a one-line summary:
/// bounded however long the (public, forgeable) list
/// is, with the tail counted, never silently dropped.
/// An empty list states that the verdict itself is
/// inconsistent instead of trailing off after a colon.
pub(crate) fn bounded_problem_summary(problems: &[String]) -> String {
    if problems.is_empty() {
        return "inconsistent plan counts (no problem recorded)".into();
    }
    const SHOWN: usize = 8;
    let mut parts: Vec<String> = problems
        .iter()
        .take(SHOWN)
        .map(|p| sanitize_metadata_line(p))
        .collect();
    if problems.len() > SHOWN {
        parts.push(format!(
            "... and {} more problem(s)",
            problems.len() - SHOWN
        ));
    }
    parts.join("; ")
}

/// Cabinet shape facts the listing alone does not show:
/// previous/next-cabinet set membership, trailing bytes
/// past the declared cabinet size (a smuggled second
/// payload), and folder-stream ranges that overlap (two
/// entries aliasing the same bytes) or leave unreferenced
/// gaps (hidden bytes no entry names). Pure header/listing
/// walk, bounded by the entry cap in core's lister.
pub(crate) fn cab_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    if data.len() < 36 || !data.starts_with(b"MSCF") {
        return warnings;
    }
    let declared = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let flags = u16::from_le_bytes(data[30..32].try_into().unwrap());
    if flags & 0x0001 != 0 {
        warnings.push(
            "cabinet set: a previous cabinet exists; this file alone may be incomplete".to_string(),
        );
    }
    if flags & 0x0002 != 0 {
        warnings.push(
            "cabinet set: a next cabinet exists; this file alone may be incomplete".to_string(),
        );
    }
    if declared == 0 {
        warnings.push(
            "declared cabinet size is zero; the cabinet header describes no cabinet".to_string(),
        );
    }
    if flags & !0x0007 != 0 {
        warnings.push(format!(
            "cabinet header sets reserved flag bit(s) {:#06x}",
            flags & !0x0007
        ));
    }
    if declared > data.len() {
        warnings.push(format!(
            "declared cabinet size {declared} runs past the {} bytes present (truncated cabinet)",
            data.len()
        ));
    }
    if declared > 0 && declared < 36 {
        warnings.push(format!(
            "declared cabinet size {declared} is smaller than a cabinet header"
        ));
    }
    if declared > 0 && declared < data.len() {
        warnings.push(format!(
            "{} trailing byte(s) past the declared cabinet size (not part of this cabinet)",
            data.len() - declared
        ));
    }
    if let Ok(listed) = crabby_core::cab::list_cab(data) {
        // Per-folder entry ranges, sorted: overlap means two
        // entries alias the same stream bytes; a gap means
        // stream bytes no entry references.
        let mut ranges: Vec<(usize, u64, u64, &str)> = listed
            .iter()
            .filter_map(|e| {
                e.folder.filter(|_| e.size > 0).map(|folder| {
                    (
                        folder,
                        e.folder_offset,
                        e.folder_offset + e.size,
                        e.name.as_str(),
                    )
                })
            })
            .collect();
        ranges.sort_by_key(|&(folder, start, _, _)| (folder, start));
        // (folder, furthest end so far, entry that set it)
        let mut prev: Option<(usize, u64, &str)> = None;
        for (folder, start, end, name) in ranges {
            match prev {
                Some((prev_folder, prev_end, prev_name)) if prev_folder == folder => {
                    if start < prev_end {
                        warnings.push(format!(
                            "cabinet entries {prev_name:?} and {name:?} overlap in their folder stream (aliased bytes)"
                        ));
                    } else if start > prev_end {
                        warnings.push(format!(
                            "{} unreferenced byte(s) in cabinet folder stream before {name:?} (gap no entry names)",
                            start - prev_end
                        ));
                    }
                    if end > prev_end {
                        prev = Some((folder, end, name));
                    }
                }
                _ => {
                    if start > 0 {
                        warnings.push(format!(
                            "{start} unreferenced byte(s) at the start of cabinet folder stream before {name:?} (gap no entry names)"
                        ));
                    }
                    prev = Some((folder, end, name));
                }
            }
        }
    }
    // Header/record metadata the listing does not show:
    // reserved fields, version, cabinet index without
    // set flags, record counts vs the records that tile
    // the structure, unreferenced structure bytes, entry
    // extents past the folder stream, CFDATA checksums,
    // DOS date/time and reserved attribute bits. Bounded
    // walks; any inconsistency stops that walk.
    {
        let u16at = |at: usize| -> Option<u16> {
            data.get(at..at + 2)
                .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
        };
        let u32at = |at: usize| -> Option<u32> {
            data.get(at..at + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        };
        for (label, at) in [("reserved1", 4usize), ("reserved2", 12), ("reserved3", 20)] {
            if u32at(at).is_some_and(|v| v != 0) {
                warnings.push(format!(
                    "cabinet header {label} field is non-zero (reserved)"
                ));
            }
        }
        if (data[24], data[25]) != (3, 1) {
            warnings.push(format!(
                "cabinet version {}.{} is not 3.1",
                data[24], data[25]
            ));
        }
        if flags & 0x0003 == 0 && u16at(32).is_some_and(|i| i != 0) {
            warnings.push(
                "cabinet set id is non-zero but no previous/next cabinet is declared".to_string(),
            );
        }
        if flags & 0x0003 == 0 && u16at(34).is_some_and(|i| i != 0) {
            warnings.push(
                "cabinet index is non-zero but no previous/next cabinet is declared; this file alone may be incomplete"
                    .to_string(),
            );
        }
        let coff_files = u32at(16).unwrap_or(0) as usize;
        let c_folders = u16at(26).unwrap_or(0) as usize;
        let c_files = u16at(28).unwrap_or(0) as usize;
        // Folder records follow the header plus any
        // prev/next names (reserved-area cabinets, flag
        // 0x0004, keep their own layout and are skipped).
        if flags & 0x0004 != 0 {
            warnings.push(
                "cabinet reserved-area flag set; reserved header/folder/data areas are not judged here"
                    .to_string(),
            );
        }
        let mut folder_at = 36usize;
        let mut layout_ok = flags & 0x0004 == 0;
        if layout_ok {
            for flag in [0x0001u16, 0x0002] {
                if flags & flag != 0 {
                    for _ in 0..2 {
                        match data[folder_at.min(data.len())..]
                            .iter()
                            .position(|&b| b == 0)
                        {
                            Some(n) => {
                                if n == 0 {
                                    warnings.push(
                                        "cabinet previous/next cabinet name is empty".to_string(),
                                    );
                                }
                                folder_at += n + 1;
                            }
                            None => layout_ok = false,
                        }
                    }
                }
            }
        }
        if layout_ok && coff_files >= folder_at && coff_files <= data.len() {
            let folder_bytes = coff_files - folder_at;
            if folder_bytes % 8 != 0 || folder_bytes / 8 != c_folders {
                warnings.push(format!(
                    "cabinet folder count {c_folders} does not match the {} folder record(s) present",
                    folder_bytes / 8
                ));
            }
            // Folder stream extents + CFDATA checksums.
            let mut folder_streams: Vec<u64> = Vec::new();
            let mut data_starts: Vec<usize> = Vec::new();
            let mut data_ends: Vec<usize> = Vec::new();
            for i in 0..c_folders.min(1024) {
                let at = folder_at + i * 8;
                let (Some(coff), Some(blocks)) = (u32at(at), u16at(at + 4)) else {
                    break;
                };
                // typeCompress: low 5 bits are the type
                // (0 stored, 1 MSZIP, 2 Quantum, 3 LZX);
                // parameter bits are defined only for
                // Quantum/LZX.
                let compress = u16at(at + 6).unwrap_or(0);
                let kind = compress & 0x001f;
                // Parameter bits 8-12 are defined only for
                // Quantum (memory 10-21) and LZX (window
                // 15-21); bits 5-7 and 13-15 are reserved
                // for every type.
                let param = (compress >> 8) & 0x001f;
                if kind > 3
                    || (kind <= 1 && compress & !0x001f != 0)
                    || (kind >= 2 && compress & 0xe0e0 != 0)
                {
                    warnings.push(format!(
                        "cabinet folder compression type {compress:#06x} is reserved or carries undefined parameter bits"
                    ));
                } else if kind == 2 && !(10..=21).contains(&param) {
                    warnings.push(format!(
                        "cabinet Quantum memory parameter {param} is outside the defined 10-21 range"
                    ));
                } else if kind == 3 && !(15..=21).contains(&param) {
                    warnings.push(format!(
                        "cabinet LZX window parameter {param} is outside the defined 15-21 range"
                    ));
                }
                if (coff as usize) < coff_files {
                    warnings.push(format!(
                        "cabinet folder data offset {coff} points into the cabinet header/records"
                    ));
                } else if (coff as usize) > coff_files
                    && (coff as usize) < coff_files + c_files * 17
                {
                    // File records occupy at least 17 bytes
                    // each from coffFiles; data starting
                    // inside that span overlaps the records.
                    warnings.push(format!(
                        "cabinet folder data offset {coff} overlaps the cabinet file records"
                    ));
                }
                data_starts.push(coff as usize);
                let mut at = coff as usize;
                let mut total_uncomp: u64 = 0;
                let mut blocks_read = 0usize;
                for _ in 0..blocks {
                    let (Some(checksum), Some(cb_data), Some(cb_uncomp)) =
                        (u32at(at), u16at(at + 4), u16at(at + 6))
                    else {
                        break;
                    };
                    blocks_read += 1;
                    if cb_uncomp > 32768 {
                        warnings.push(format!(
                            "cabinet data block uncompressed size {cb_uncomp} exceeds the 32 KiB block maximum"
                        ));
                    }
                    // Stored blocks carry cbData == cbUncomp;
                    // MSZIP blocks open with the CK signature
                    // before the deflate stream.
                    if kind == 0 && cb_data != cb_uncomp {
                        warnings.push(format!(
                            "cabinet stored data block cbData {cb_data} does not equal cbUncomp {cb_uncomp} (block size lie)"
                        ));
                    }
                    if kind != 0 && cb_data as u32 > cb_uncomp as u32 + 1024 {
                        // No CAB codec expands a block by
                        // more than its framing overhead; a
                        // cbData far past cbUncomp is a size
                        // lie readers split on.
                        warnings.push(format!(
                            "cabinet compressed block cbData {cb_data} far exceeds cbUncomp {cb_uncomp} (compressed block size lie)"
                        ));
                    }
                    if kind == 1 && data.get(at + 8..at + 10) != Some(b"CK".as_slice()) {
                        warnings
                            .push("cabinet MSZIP data block lacks the CK signature".to_string());
                    }
                    total_uncomp += cb_uncomp as u64;
                    if checksum != 0 {
                        // Cabinet checksum: XOR of LE u32
                        // words from cbData through the data,
                        // final partial word zero-padded.
                        let end = (at + 8 + cb_data as usize).min(data.len());
                        let mut sum = 0u32;
                        let mut word_at = at + 4;
                        while word_at < end {
                            let mut word = [0u8; 4];
                            let take = (end - word_at).min(4);
                            word[..take].copy_from_slice(&data[word_at..word_at + take]);
                            sum ^= u32::from_le_bytes(word);
                            word_at += 4;
                        }
                        if sum != checksum {
                            warnings.push(
                                "cabinet data block checksum does not match its bytes".to_string(),
                            );
                        }
                    }
                    at += 8 + cb_data as usize;
                    if at > data.len() {
                        break;
                    }
                }
                if blocks_read < blocks as usize {
                    warnings.push(format!(
                        "cabinet folder data block count {blocks} does not match the {blocks_read} block(s) present (truncated cabinet)"
                    ));
                }
                folder_streams.push(total_uncomp);
                data_ends.push(at.min(data.len()));
            }
            let declared_uncomp: u64 = folder_streams.iter().sum();
            if declared_uncomp > wrapper_decode_cap(data.len() as u64) {
                warnings.push(format!(
                    "cabinet declared uncompressed size {declared_uncomp} exceeds the decompression ratio budget for {} archive byte(s)",
                    data.len()
                ));
            }
            // File records tile from coffFiles to the first
            // data block; count what tiles, judge the rest.
            let data_start = data_starts.iter().min().copied().unwrap_or(data.len());
            let mut at = coff_files;
            let mut records = 0usize;
            let mut referenced_folders: Vec<bool> = vec![false; folder_streams.len()];
            let mut seen_names: Vec<String> = Vec::new();
            while at + 16 <= data_start.min(data.len()) && records <= 100_000 {
                let Some(name_end) = data[at + 16..data_start.min(data.len())]
                    .iter()
                    .position(|&b| b == 0)
                else {
                    break;
                };
                let size = u32at(at).unwrap_or(0) as u64;
                let offset = u32at(at + 4).unwrap_or(0) as u64;
                let folder = u16at(at + 8).unwrap_or(0) as usize;
                let dos_date = u16at(at + 10).unwrap_or(0);
                let dos_time = u16at(at + 12).unwrap_or(0);
                let attribs = u16at(at + 14).unwrap_or(0);
                let month = (dos_date >> 5) & 0x0f;
                let day = dos_date & 0x1f;
                let year = 1980 + (dos_date >> 9) as u32;
                let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                let days_in_month = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if leap => 29,
                    2 => 28,
                    _ => 0,
                };
                if !(1..=12).contains(&month)
                    || day == 0
                    || day > days_in_month
                    || dos_time >> 11 > 23
                    || (dos_time >> 5) & 0x3f > 59
                    || dos_time & 0x1f > 29
                {
                    warnings.push("cabinet entry DOS date/time is out of range".to_string());
                }
                if attribs & 0x0080 != 0
                    && std::str::from_utf8(&data[at + 16..at + 16 + name_end]).is_err()
                {
                    warnings.push(
                        "cabinet entry name is not valid UTF-8 but the UTF-8 attribute is set (encoding lie)"
                            .to_string(),
                    );
                }
                if attribs & 0x0010 != 0 && size > 0 {
                    warnings.push("cabinet directory entry carries payload bytes".to_string());
                }
                if name_end == 0 {
                    warnings.push("cabinet entry name is empty".to_string());
                }
                let entry_name =
                    String::from_utf8_lossy(&data[at + 16..at + 16 + name_end]).into_owned();
                // Duplicate judging folds ASCII case: the
                // cabinet namespace is Windows', where
                // `a.txt` and `A.txt` are one name.
                let entry_key = entry_name.to_ascii_lowercase();
                if seen_names.contains(&entry_key) {
                    warnings.push(format!(
                        "cabinet duplicate entry name {entry_name:?} (readers split on which one counts)"
                    ));
                }
                seen_names.push(entry_key);
                if folder >= 0xfffd {
                    // Continued-folder markers name another
                    // cabinet; without the matching set flag
                    // this file alone cannot hold the entry.
                    let needs = match folder {
                        0xfffd => 0x0001,
                        0xfffe => 0x0002,
                        _ => 0x0003,
                    };
                    if flags & needs != needs {
                        warnings.push(format!(
                            "cabinet entry folder {folder:#06x} is continued across cabinets but no matching previous/next cabinet is declared"
                        ));
                    }
                } else if folder < referenced_folders.len() {
                    referenced_folders[folder] = true;
                } else {
                    warnings.push(format!(
                        "cabinet entry names folder {folder}, past the {c_folders} folder(s) present"
                    ));
                }
                if attribs & !0x00f7 != 0 {
                    warnings.push(format!(
                        "cabinet entry attributes {attribs:#06x} set reserved bits"
                    ));
                }
                if let Some(&stream_len) = folder_streams.get(folder) {
                    if offset + size > stream_len {
                        warnings.push(format!(
                            "cabinet entry extent {}..{} runs past its {}-byte folder stream",
                            offset,
                            offset + size,
                            stream_len
                        ));
                    }
                }
                records += 1;
                at += 16 + name_end + 1;
            }
            if records != c_files {
                warnings.push(format!(
                    "cabinet file count {c_files} does not match the {records} file record(s) present"
                ));
            }
            if records == c_files {
                for (folder, &referenced) in referenced_folders.iter().enumerate() {
                    if !referenced && folder_streams.get(folder).copied().unwrap_or(0) > 0 {
                        warnings.push(format!(
                            "cabinet folder {folder} stream is unreferenced by any entry (hidden bytes)"
                        ));
                    }
                }
            }
            if at < data_start && records == c_files {
                warnings.push(format!(
                    "{} unreferenced byte(s) between cabinet file records and data (gap no entry names)",
                    data_start - at
                ));
            }
            // Folder data areas must tile up to the
            // declared cabinet size: junk after (or
            // between) data areas inside cbCabinet is
            // hidden bytes no record names.
            if declared > 0 && declared <= data.len() && !data_ends.is_empty() {
                let mut areas: Vec<(usize, usize)> = data_starts
                    .iter()
                    .copied()
                    .zip(data_ends.iter().copied())
                    .collect();
                areas.sort_unstable();
                let mut cursor = areas[0].1;
                for &(start, end) in &areas[1..] {
                    if start > cursor {
                        warnings.push(format!(
                            "{} unreferenced byte(s) between cabinet folder data areas (gap no record names)",
                            start - cursor
                        ));
                    }
                    cursor = cursor.max(end);
                }
                if cursor < declared {
                    warnings.push(format!(
                        "{} unreferenced byte(s) inside the declared cabinet size after the folder data (not tiled by any record)",
                        declared - cursor
                    ));
                }
            }
        }
    }
    // One warning per overlapping/gapped entry over a
    // 100k-entry cabinet flooded every surface that shows
    // probe warnings; cap with the tail counted.
    const MAX_SHAPE_WARNINGS: usize = 32;
    if warnings.len() > MAX_SHAPE_WARNINGS {
        let more = warnings.len() - MAX_SHAPE_WARNINGS;
        warnings.truncate(MAX_SHAPE_WARNINGS);
        warnings.push(format!(
            "... and {more} more cabinet shape warning(s) (truncated)"
        ));
    }
    warnings
}

/// LZ4 stream shape facts the decoded listing does not
/// show: skippable frames (arbitrary hidden bytes a reader
/// must skip), concatenated frames, and legacy frames.
/// Bounded frame walk over headers/block sizes only; any
/// inconsistency stops the walk (the decoder itself will
/// refuse such a stream at open).
/// xxHash32, for the LZ4 frame header checksum (the
/// descriptor is at most 14 bytes; the general form is
/// kept so the helper is obviously the real algorithm).
fn xxh32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;
    let mut pos = 0usize;
    let mut hash = if data.len() >= 16 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while pos + 16 <= data.len() {
            for (i, acc) in v.iter_mut().enumerate() {
                let lane =
                    u32::from_le_bytes(data[pos + i * 4..pos + i * 4 + 4].try_into().unwrap());
                *acc = acc
                    .wrapping_add(lane.wrapping_mul(P2))
                    .rotate_left(13)
                    .wrapping_mul(P1);
            }
            pos += 16;
        }
        v[0].rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };
    hash = hash.wrapping_add(data.len() as u32);
    while pos + 4 <= data.len() {
        let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        hash = hash
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        pos += 4;
    }
    while pos < data.len() {
        hash = hash
            .wrapping_add((data[pos] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        pos += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 16;
    hash
}

pub(crate) fn lz4_shape_warnings(data: &[u8]) -> Vec<String> {
    const MAGIC: u32 = 0x184D_2204;
    const LEGACY: u32 = 0x184C_2102;
    let mut warnings = Vec::new();
    let mut pos = 0usize;
    let mut frames = 0usize;
    let mut skippable = 0usize;
    let mut skippable_bytes = 0u64;
    let mut legacy = 0usize;
    let mut declared_cumulative: u64 = 0;
    let mut declared_warned = false;
    let u32at = |data: &[u8], pos: usize| -> Option<u32> {
        data.get(pos..pos + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    while pos < data.len() {
        let Some(magic) = u32at(data, pos) else { break };
        pos += 4;
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            let Some(size) = u32at(data, pos) else { break };
            pos += 4;
            match pos.checked_add(size as usize).filter(|&e| e <= data.len()) {
                Some(end) => {
                    skippable += 1;
                    skippable_bytes += size as u64;
                    pos = end;
                }
                None => {
                    warnings.push(format!(
                        "truncated skippable LZ4 frame claiming {size} hidden byte(s) past end of file"
                    ));
                    pos = data.len();
                    break;
                }
            }
        } else if magic == MAGIC {
            frames += 1;
            let (Some(&flg), Some(&bd)) = (data.get(pos), data.get(pos + 1)) else {
                warnings.push("truncated LZ4 frame: header descriptor is cut short".to_string());
                pos = data.len();
                break;
            };
            // Header fields readers split on: version must
            // be 01, reserved FLG/BD bits zero, BD block-max
            // code assigned, header checksum exact.
            if flg >> 6 != 0x01 {
                warnings.push(format!(
                    "LZ4 frame header version {} is not 01 (reserved version)",
                    flg >> 6
                ));
            }
            if flg & 0x02 != 0 {
                warnings.push("LZ4 frame header sets a reserved FLG bit".to_string());
            }
            if bd & 0x8f != 0 || !matches!((bd >> 4) & 0x07, 4..=7) {
                warnings.push(format!(
                    "LZ4 frame header BD byte {bd:#04x} sets reserved bits or an unassigned block-max code"
                ));
            }
            let block_max = match (bd >> 4) & 0x07 {
                4 => 64 * 1024usize,
                5 => 256 * 1024,
                6 => 1024 * 1024,
                7 => 4 * 1024 * 1024,
                _ => usize::MAX,
            };
            let descriptor_at = pos;
            pos += 2;
            let mut content_size: Option<u64> = None;
            if flg & 0x08 != 0 {
                content_size = data
                    .get(pos..pos + 8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
                pos += 8;
            }
            if flg & 0x01 != 0 {
                // A dictionary id names an external
                // dictionary this file does not carry.
                if let Some(dict_id) = u32at(data, pos) {
                    if dict_id == 0 {
                        warnings.push(
                            "LZ4 frame dictionary-id flag set but the dictionary id is zero"
                                .to_string(),
                        );
                    } else {
                        warnings.push(format!(
                            "LZ4 frame requires an external dictionary (dictionary id {dict_id:#010x})"
                        ));
                    }
                }
                pos += 4;
            }
            if pos >= data.len() {
                warnings.push("truncated LZ4 frame: header checksum is missing".to_string());
                pos = data.len();
                break;
            }
            if let Some(descriptor) = data.get(descriptor_at..pos) {
                let expected = ((xxh32(descriptor, 0) >> 8) & 0xff) as u8;
                if data.get(pos) != Some(&expected) {
                    warnings.push(
                        "LZ4 frame header checksum does not match the descriptor".to_string(),
                    );
                }
            }
            pos += 1; // header checksum
                      // Stored-block content is knowable without
                      // decoding; compressed blocks make the content
                      // size/checksum unverifiable here (the decoder
                      // refuses mismatches at open).
            let mut stored_content: Vec<u8> = Vec::new();
            let mut all_stored = true;
            let mut frame_truncated = false;
            loop {
                let Some(header) = u32at(data, pos) else {
                    warnings.push(
                        "truncated LZ4 frame: block header/end mark is cut short".to_string(),
                    );
                    frame_truncated = true;
                    pos = data.len();
                    break;
                };
                pos += 4;
                if header == 0 {
                    break;
                }
                let size = (header & 0x7FFF_FFFF) as usize;
                if size > block_max {
                    warnings.push(format!(
                        "LZ4 block size {size} exceeds the BD block maximum {block_max}"
                    ));
                } else if header & 0x8000_0000 == 0 && size >= block_max {
                    // A compressed block is smaller than the
                    // block maximum by definition; at the
                    // maximum it would have been stored.
                    warnings.push(format!(
                        "LZ4 compressed block size {size} is at the BD block maximum {block_max} (not a compressed block)"
                    ));
                }
                let Some(end) = pos.checked_add(size).filter(|&e| e <= data.len()) else {
                    warnings.push(
                        "truncated LZ4 frame: block payload runs past end of file".to_string(),
                    );
                    frame_truncated = true;
                    pos = data.len();
                    break;
                };
                if header & 0x8000_0000 != 0 {
                    // Bound retained content: past the cap
                    // the checksum is the decoder's to judge.
                    if stored_content.len() + size <= 16 * 1024 * 1024 {
                        stored_content.extend_from_slice(&data[pos..end]);
                    } else {
                        all_stored = false;
                    }
                } else {
                    all_stored = false;
                }
                if flg & 0x10 != 0 {
                    match u32at(data, end) {
                        Some(stored) => {
                            if stored != xxh32(&data[pos..end], 0) {
                                warnings.push(
                                    "LZ4 block checksum does not match the block data".to_string(),
                                );
                            }
                        }
                        None => {
                            warnings.push(
                                "truncated LZ4 frame: block checksum is cut short".to_string(),
                            );
                            frame_truncated = true;
                        }
                    }
                    pos = end + 4;
                } else {
                    pos = end;
                }
                if frame_truncated {
                    pos = data.len();
                    break;
                }
            }
            if frame_truncated {
                break;
            }
            if let Some(declared) = content_size {
                declared_cumulative = declared_cumulative.saturating_add(declared);
                if !all_stored {
                    warnings.push(
                        "LZ4 content size present but not verified here (compressed blocks)"
                            .to_string(),
                    );
                }
                if all_stored && declared != stored_content.len() as u64 {
                    warnings.push(format!(
                        "LZ4 declared content size {declared} does not match the {} stored byte(s)",
                        stored_content.len()
                    ));
                }
                // A declared size past the ratio budget is
                // a bomb by declaration even when a
                // compressed block hides the regenerated
                // bytes from this walk.
                if declared_cumulative > wrapper_decode_cap(data.len() as u64) && !declared_warned {
                    declared_warned = true;
                    warnings.push(format!(
                        "LZ4 declared content size {declared_cumulative} exceeds the decompression ratio budget for {} archive byte(s)",
                        data.len()
                    ));
                }
            }
            if flg & 0x04 != 0 {
                match u32at(data, pos) {
                    Some(stored) => {
                        if all_stored && stored != xxh32(&stored_content, 0) {
                            warnings.push(
                                "LZ4 content checksum does not match the content".to_string(),
                            );
                        } else if !all_stored {
                            warnings.push(
                                "LZ4 content checksum present but not verified here (compressed blocks)"
                                    .to_string(),
                            );
                        }
                    }
                    None => {
                        warnings
                            .push("truncated LZ4 frame: content checksum is cut short".to_string());
                        pos = data.len();
                        break;
                    }
                }
                pos += 4;
            }
            if pos > data.len() {
                break;
            }
        } else if magic == LEGACY {
            frames += 1;
            legacy += 1;
            // Legacy blocks run until EOF or a following
            // frame magic where a block size would sit.
            loop {
                if pos >= data.len() {
                    break;
                }
                if let Some(next) = u32at(data, pos) {
                    if next == MAGIC
                        || next == LEGACY
                        || (0x184D_2A50..=0x184D_2A5F).contains(&next)
                    {
                        break;
                    }
                }
                let Some(size) = u32at(data, pos) else {
                    warnings
                        .push("truncated legacy LZ4 frame: block size is cut short".to_string());
                    pos = data.len();
                    break;
                };
                pos += 4;
                if size > 8 * 1024 * 1024 {
                    warnings.push(format!(
                        "legacy LZ4 block size {size} exceeds the 8 MiB legacy block maximum"
                    ));
                }
                match pos.checked_add(size as usize).filter(|&e| e <= data.len()) {
                    Some(end) => pos = end,
                    None => {
                        warnings.push(
                            "truncated legacy LZ4 frame: block payload runs past end of file"
                                .to_string(),
                        );
                        pos = data.len();
                        break;
                    }
                }
            }
        } else {
            break;
        }
    }
    if (frames >= 1 || skippable >= 1) && pos < data.len() {
        warnings.push(format!(
            "{} trailing byte(s) after the last LZ4 frame (not part of the file)",
            data.len() - pos
        ));
    }
    if skippable > 0 {
        warnings.push(format!(
            "{skippable} skippable LZ4 frame(s) carrying {skippable_bytes} hidden byte(s) (skipped by readers, not part of the file)"
        ));
    }
    if frames > 1 {
        warnings.push(format!(
            "concatenated LZ4 stream: {frames} frames decoded as one file"
        ));
    }
    if legacy > 0 {
        warnings.push("legacy LZ4 frame format (no checksums)".to_string());
    }
    warnings
}

/// Gzip stream shape facts the decoded listing does not
/// show: concatenated members (decoded as one file) and
/// trailing bytes after the last member (ignored or refused
/// by readers — either way, named). Walks members by
/// inflating each body through core's consumed-bytes
/// inflater, capped at the same ratio bound as open, so the
/// walk allocates no more than the decode it describes.
/// Any inconsistency stops the walk silently: the decoder
/// itself refuses such a stream at open.
pub(crate) fn gzip_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut pos = 0usize;
    let mut members = 0usize;
    let mut decoded_total: u64 = 0;
    while pos < data.len() {
        if data.len() - pos < 18 || data[pos] != 0x1f || data[pos + 1] != 0x8b {
            break;
        }
        let flags = data[pos + 3];
        if data[pos + 2] != 8 {
            warnings.push(format!(
                "gzip member compression method {} is not 8 (deflate)",
                data[pos + 2]
            ));
            break;
        }
        if flags & 0xe0 != 0 {
            warnings.push(if members >= 1 {
                "later gzip member sets a reserved flag bit".to_string()
            } else {
                "gzip member sets a reserved flag bit".to_string()
            });
            break;
        }
        let mut at = pos + 10;
        let mut extra: &[u8] = &[];
        if flags & 0x04 != 0 {
            let Some(xlen) = data
                .get(at..at + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            else {
                break;
            };
            extra = data.get(at + 2..at + 2 + xlen).unwrap_or(&[]);
            at += 2 + xlen;
        }
        let mut ok = true;
        let mut bgzf_bsize: Option<u16> = None;
        let mut stored_name: Option<&[u8]> = None;
        let mut stored_comment: Option<&[u8]> = None;
        for flag in [0x08u8, 0x10] {
            if flags & flag != 0 {
                match data[at.min(data.len())..].iter().position(|&b| b == 0) {
                    Some(n) => {
                        if flag == 0x08 {
                            stored_name = data.get(at..at + n);
                        } else {
                            stored_comment = data.get(at..at + n);
                        }
                        at += n + 1;
                    }
                    None => ok = false,
                }
            }
        }
        if !ok || at > data.len() {
            break;
        }
        // Extra-subfield judging applies to the first
        // member too at probe time (strict audit already
        // judged it; probe parity was missing).
        if members == 0 && flags & 0x04 != 0 && warnings.len() < 32 {
            let mut seen: std::collections::HashSet<[u8; 2]> = std::collections::HashSet::new();
            let mut sub = 0usize;
            while sub + 4 <= extra.len() && warnings.len() < 32 {
                let id = [extra[sub], extra[sub + 1]];
                let len = u16::from_le_bytes([extra[sub + 2], extra[sub + 3]]) as usize;
                if sub + 4 + len > extra.len() {
                    warnings.push("gzip member extra subfield runs past the extra field".into());
                    break;
                }
                if seen.contains(&id) {
                    warnings.push(format!(
                        "gzip member extra field repeats duplicate subfield {:?}",
                        String::from_utf8_lossy(&id)
                    ));
                }
                seen.insert(id);
                if id[1] == 0 || !id.iter().all(|b| b.is_ascii_graphic()) {
                    warnings.push(format!(
                        "gzip member extra subfield {:?} uses a reserved id",
                        String::from_utf8_lossy(&id)
                    ));
                }
                if &id == b"BC" {
                    // BGZF: BSIZE is the whole member
                    // size minus one; random-access
                    // readers seek by it.
                    if len != 2 {
                        warnings.push(format!(
                            "gzip BGZF BC subfield length {len} is not 2 (BSIZE lie)"
                        ));
                    } else {
                        bgzf_bsize = Some(u16::from_le_bytes([extra[sub + 4], extra[sub + 5]]));
                    }
                }
                sub += 4 + len;
            }
            if sub != extra.len() && sub + 4 > extra.len() && !extra.is_empty() {
                warnings.push("gzip member extra field ends mid-subfield".into());
            }
        }
        // Later members get first-member header judging
        // (probe parity with the strict audit): a hostile
        // stored name/comment, duplicate/reserved extra
        // subfields, or undefined header fields in member
        // two must not hide behind a clean first member.
        // Bounded: the warning list itself never floods.
        if members >= 1 && warnings.len() < 32 {
            let mut warn = |text: String| {
                if warnings.len() < 32 {
                    warnings.push(text);
                }
            };
            if flags & 0x01 != 0 {
                warn("later gzip member FTEXT flag set".into());
            }
            let mtime = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
            if mtime > i32::MAX as u32 {
                warn("later gzip member MTIME is past the signed 32-bit boundary".into());
            }
            if !matches!(data[pos + 8], 0 | 2 | 4) {
                warn("later gzip member has an undefined XFL value".into());
            }
            if (19..=254).contains(&data[pos + 9]) {
                warn("later gzip member has an unassigned OS id".into());
            }
            if flags & 0x04 != 0 {
                if extra.is_empty() {
                    warn("later gzip member FEXTRA flag set but the extra field is empty".into());
                }
                let mut seen: std::collections::HashSet<[u8; 2]> = std::collections::HashSet::new();
                let mut sub = 0usize;
                while sub + 4 <= extra.len() {
                    let id = [extra[sub], extra[sub + 1]];
                    let len = u16::from_le_bytes([extra[sub + 2], extra[sub + 3]]) as usize;
                    if sub + 4 + len > extra.len() {
                        warn("later gzip member extra subfield runs past the extra field".into());
                        break;
                    }
                    if seen.contains(&id) {
                        warn(format!(
                            "later gzip member extra field repeats duplicate subfield {:?}",
                            String::from_utf8_lossy(&id)
                        ));
                    }
                    seen.insert(id);
                    if id[1] == 0 || !id.iter().all(|b| b.is_ascii_graphic()) {
                        warn(format!(
                            "later gzip member extra subfield {:?} uses a reserved id",
                            String::from_utf8_lossy(&id)
                        ));
                    }
                    if &id == b"BC" {
                        if len != 2 {
                            warn(format!(
                                "later gzip BGZF BC subfield length {len} is not 2 (BSIZE lie)"
                            ));
                        } else {
                            bgzf_bsize = Some(u16::from_le_bytes([extra[sub + 4], extra[sub + 5]]));
                        }
                    }
                    sub += 4 + len;
                }
                if sub != extra.len() && sub + 4 > extra.len() && !extra.is_empty() {
                    warn("later gzip member extra field ends mid-subfield".into());
                }
            }
            if let Some(name) = stored_name {
                match std::str::from_utf8(name) {
                    Ok(name) if name.is_empty() => {
                        warn("later gzip member stored name is empty".into())
                    }
                    Ok(name) => {
                        if !name.is_ascii() {
                            warn(
                                "later gzip member stored name encoding is ambiguous (ISO-8859-1 vs UTF-8)"
                                    .into(),
                            );
                        }
                        if crate::analysis::unsafe_entry_name(name) || name.contains(['/', '\\']) {
                            warn(format!(
                                "later gzip member stored name {name:?} is unsafe or carries directory components"
                            ));
                        } else if crate::analysis::windows_hostile_name(name) {
                            warn(format!(
                                "later gzip member stored name {name:?} is Windows-hostile"
                            ));
                        }
                    }
                    Err(_) => warn("later gzip member stored name is not valid UTF-8".into()),
                }
            }
            if let Some(comment) = stored_comment {
                match std::str::from_utf8(comment) {
                    Ok(comment) if comment.is_empty() => {
                        warn("later gzip member stored comment is empty".into())
                    }
                    Ok(comment) => {
                        if !comment.is_ascii() {
                            warn(
                                "later gzip member stored comment encoding is ambiguous (ISO-8859-1 vs UTF-8)"
                                    .into(),
                            );
                        }
                        if comment
                            .chars()
                            .any(|c| c.is_control() || is_invisible_format(c))
                        {
                            warn(
                                "later gzip member stored comment contains control/format characters"
                                    .into(),
                            );
                        }
                    }
                    Err(_) => warn("later gzip member stored comment is not valid UTF-8".into()),
                }
            }
        }
        if flags & 0x02 != 0 {
            // FHCRC is the low 16 bits of the header CRC32;
            // a lie in a later member hid behind the walk
            // simply skipping the two bytes.
            if members >= 1 {
                if let Some(stored) = data
                    .get(at..at + 2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                {
                    let expected = (crate::strict::crc32(&data[pos..at]) & 0xffff) as u16;
                    if stored != expected {
                        warnings.push(
                            "later gzip member header CRC (FHCRC) does not match the header"
                                .to_string(),
                        );
                    }
                }
            }
            at += 2;
        }
        if at >= data.len() {
            break;
        }
        // Cumulative cap across members: each member
        // inflating to the full wrapper cap made the walk
        // quadratic in the member count.
        let remaining = wrapper_decode_cap(data.len() as u64).saturating_sub(decoded_total);
        match crabby_core::archive::inflate_consumed_capped(&data[at..], remaining) {
            Ok((decoded, consumed)) => {
                decoded_total = decoded_total.saturating_add(decoded.len() as u64);
                members += 1;
                // Trailer CRC32/ISIZE are knowable from the
                // inflated bytes the walk already holds.
                if let Some(trailer) = data.get(at + consumed..at + consumed + 8) {
                    let stored_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
                    let stored_isize = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
                    if stored_crc != crate::strict::crc32(&decoded) {
                        warnings.push(
                            "gzip member trailer CRC32 does not match the decoded bytes"
                                .to_string(),
                        );
                    }
                    if stored_isize != (decoded.len() as u64 & 0xffff_ffff) as u32 {
                        warnings.push(
                            "gzip member trailer ISIZE does not match the decoded size".to_string(),
                        );
                    }
                }
                if let Some(bsize) = bgzf_bsize {
                    let member_total = at + consumed + 8 - pos;
                    if bsize as usize + 1 != member_total {
                        warnings.push(format!(
                            "gzip BGZF BSIZE {bsize} does not match the {member_total}-byte member (BSIZE lie)"
                        ));
                    }
                }
                pos = at + consumed + 8; // CRC32 + ISIZE trailer
                if pos > data.len() {
                    // Deflate body ended but the trailer is
                    // cut: silently breaking called a
                    // truncated member a clean single member.
                    warnings.push(format!(
                        "truncated gzip member: trailer runs {} byte(s) past end of file",
                        pos - data.len()
                    ));
                    break;
                }
            }
            Err(e) => {
                // A cut or invalid deflate body probed
                // clean when it was the first member: the
                // trailing check only fired after a whole
                // member had decoded.
                let text = e.to_string().to_lowercase();
                if text.contains("cap") || text.contains("limit") || text.contains("exceed") {
                    warnings.push(
                        "gzip member decoded size exceeds the decompression ratio budget"
                            .to_string(),
                    );
                } else {
                    warnings.push("gzip member deflate body is invalid or truncated".to_string());
                }
                break;
            }
        }
    }
    if members > 1 {
        warnings.push(format!(
            "concatenated gzip stream: {members} members decoded as one file"
        ));
    }
    if members >= 1 && pos < data.len() {
        warnings.push(format!(
            "{} trailing byte(s) after the last gzip member (not part of the file)",
            data.len() - pos
        ));
    }
    warnings
}

/// Zstd stream shape facts: skippable frames (hidden bytes,
/// the shape round 1 named for LZ4 while zstd stayed
/// silent), concatenated frames, and trailing bytes. Frame
/// walk over headers/block sizes only; any inconsistency
/// stops the walk (the decoder refuses such streams).
/// xxHash64, for the zstd content checksum (low 32 bits
/// of xxh64(content, 0) >> 11, per RFC 8878).
fn xxh64(data: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;
    fn round(acc: u64, lane: u64) -> u64 {
        acc.wrapping_add(lane.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    }
    fn merge(acc: u64, val: u64) -> u64 {
        let val = round(0, val);
        (acc ^ val).wrapping_mul(P1).wrapping_add(P4)
    }
    let lane64 = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let mut pos = 0usize;
    let mut hash = if data.len() >= 32 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while pos + 32 <= data.len() {
            for (i, acc) in v.iter_mut().enumerate() {
                *acc = round(*acc, lane64(pos + i * 8));
            }
            pos += 32;
        }
        let mut hash = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for acc in v {
            hash = merge(hash, acc);
        }
        hash
    } else {
        seed.wrapping_add(P5)
    };
    hash = hash.wrapping_add(data.len() as u64);
    while pos + 8 <= data.len() {
        let k = round(0, lane64(pos));
        hash ^= k;
        hash = hash.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        pos += 8;
    }
    if pos + 4 <= data.len() {
        let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as u64;
        hash ^= lane.wrapping_mul(P1);
        hash = hash.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        pos += 4;
    }
    while pos < data.len() {
        hash ^= (data[pos] as u64).wrapping_mul(P5);
        hash = hash.rotate_left(11).wrapping_mul(P1);
        pos += 1;
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 32;
    hash
}

pub(crate) fn zstd_shape_warnings(data: &[u8]) -> Vec<String> {
    const MAGIC: u32 = 0xFD2F_B528;
    let u32at = |pos: usize| -> Option<u32> {
        data.get(pos..pos + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let mut pos = 0usize;
    let mut frames = 0usize;
    let mut skippable = 0usize;
    let mut skippable_bytes = 0u64;
    let mut warnings = Vec::new();
    let mut declared_cumulative: u64 = 0;
    let mut declared_warned = false;
    while pos < data.len() {
        let Some(magic) = u32at(pos) else { break };
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            let Some(size) = u32at(pos + 4) else { break };
            match (pos + 8)
                .checked_add(size as usize)
                .filter(|&e| e <= data.len())
            {
                Some(end) => {
                    skippable += 1;
                    skippable_bytes += size as u64;
                    pos = end;
                }
                None => {
                    warnings.push(format!(
                        "truncated skippable zstd frame claiming {size} hidden byte(s) past end of file"
                    ));
                    pos = data.len();
                    break;
                }
            }
            continue;
        }
        if magic != MAGIC {
            break;
        }
        // Frame header: descriptor, optional window
        // descriptor, dictionary id, frame content size.
        let Some(&descriptor) = data.get(pos + 4) else {
            warnings.push("truncated zstd frame: header descriptor is missing".to_string());
            pos = data.len();
            break;
        };
        if descriptor & 0x08 != 0 {
            warnings.push("zstd frame descriptor sets the reserved bit".to_string());
        }
        let fcs_flag = descriptor >> 6;
        let single_segment = descriptor & 0x20 != 0;
        let checksum = descriptor & 0x04 != 0;
        let dict_flag = descriptor & 0x03;
        let mut at = pos + 5;
        let mut window_size: Option<u64> = None;
        if !single_segment {
            if let Some(&window_desc) = data.get(at) {
                let exponent = (window_desc >> 3) as u32;
                let mantissa = (window_desc & 0x07) as u64;
                let window_log = 10 + exponent;
                if window_log > 31 {
                    warnings.push(format!(
                        "zstd window descriptor declares windowLog {window_log}, past the format maximum 31 (absurd window)"
                    ));
                }
                let window_base = 1u64 << window_log.min(63);
                window_size = Some(window_base + (window_base / 8) * mantissa);
            }
            at += 1; // window descriptor
        }
        let dict_len = match dict_flag {
            0 => 0usize,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if dict_len > 0 {
            if let Some(bytes) = data.get(at..at + dict_len) {
                let mut dict_id = 0u64;
                for (i, b) in bytes.iter().enumerate() {
                    dict_id |= (*b as u64) << (8 * i);
                }
                if dict_id != 0 {
                    warnings.push(format!(
                        "zstd frame requires an external dictionary (dictionary id {dict_id})"
                    ));
                } else {
                    warnings.push(
                        "zstd frame dictionary-id flag set but the dictionary id is zero"
                            .to_string(),
                    );
                }
            }
        }
        at += dict_len;
        let fcs_len = match fcs_flag {
            0 => {
                if single_segment {
                    1usize
                } else {
                    0
                }
            }
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let mut content_size: Option<u64> = None;
        if fcs_len > 0 {
            if let Some(bytes) = data.get(at..at + fcs_len) {
                let mut value = 0u64;
                for (i, b) in bytes.iter().enumerate() {
                    value |= (*b as u64) << (8 * i);
                }
                content_size = Some(if fcs_flag == 1 { value + 256 } else { value });
            }
        }
        at += fcs_len;
        if at > data.len() {
            warnings.push("truncated zstd frame: header fields run past end of file".to_string());
            pos = data.len();
            break;
        }
        if single_segment {
            window_size = content_size;
        }
        // Blocks: 3-byte header (last bit, type, size).
        // Raw/RLE regenerated sizes are knowable; a
        // compressed block makes the content-size sum
        // unverifiable here.
        let mut frame_ok = true;
        let mut regenerated: u64 = 0;
        let mut regenerated_known = true;
        // Raw/RLE content is knowable without decoding;
        // retained (bounded) for the content checksum.
        let mut known_content: Vec<u8> = Vec::new();
        let mut content_known = true;
        loop {
            let Some(header) = data.get(at..at + 3) else {
                warnings.push("truncated zstd frame: block header is cut short".to_string());
                frame_ok = false;
                at = data.len();
                break;
            };
            let value = u32::from_le_bytes([header[0], header[1], header[2], 0]);
            let last = value & 1 != 0;
            let block_type = (value >> 1) & 0x3;
            let block_size = (value >> 3) as usize;
            at += 3;
            // RLE blocks carry one byte; raw/compressed
            // carry block_size bytes. Reserved type stops.
            if block_size > 128 * 1024 {
                warnings.push(format!(
                    "zstd block size {block_size} exceeds the 128 KiB block maximum (oversized block)"
                ));
            }
            if let Some(window) = window_size {
                if block_size as u64 > window && block_type != 3 {
                    warnings.push(format!(
                        "zstd block size {block_size} exceeds the declared window size {window}"
                    ));
                }
            }
            match block_type {
                0 | 1 => regenerated = regenerated.saturating_add(block_size as u64),
                2 => regenerated_known = false,
                _ => {}
            }
            let carried = match block_type {
                0 | 2 => block_size,
                1 => 1,
                _ => {
                    warnings.push("zstd block uses the reserved block type".to_string());
                    frame_ok = false;
                    break;
                }
            };
            match at.checked_add(carried).filter(|&e| e <= data.len()) {
                Some(end) => {
                    if content_known {
                        let fits =
                            known_content.len() as u64 + block_size as u64 <= 16 * 1024 * 1024;
                        match block_type {
                            0 if fits => known_content.extend_from_slice(&data[at..end]),
                            1 if fits => {
                                known_content.resize(known_content.len() + block_size, data[at])
                            }
                            _ => content_known = false,
                        }
                    }
                    at = end;
                }
                None => {
                    warnings.push(
                        "truncated zstd frame: block payload runs past end of file".to_string(),
                    );
                    frame_ok = false;
                    at = data.len();
                    break;
                }
            }
            if last {
                break;
            }
        }
        if !frame_ok {
            pos = at.max(pos);
            if pos < data.len() {
                // Reserved-type stop: trailing bytes are
                // judged by the shared trailing check.
                break;
            }
            break;
        }
        if !regenerated_known && content_size.is_some() {
            warnings.push(
                "zstd content size present but not verified here (compressed blocks)".to_string(),
            );
        }
        if regenerated_known {
            if let Some(declared) = content_size {
                if declared != regenerated {
                    warnings.push(format!(
                        "zstd declared content size {declared} does not match the {regenerated} regenerated byte(s)"
                    ));
                }
            }
        }
        // Declared/regenerated size past the wrapper ratio
        // cap is a bomb by declaration; name it at probe
        // time, not only after a full decode.
        let declared_total =
            content_size
                .unwrap_or(0)
                .max(if regenerated_known { regenerated } else { 0 });
        declared_cumulative = declared_cumulative.saturating_add(declared_total);
        if declared_cumulative > wrapper_decode_cap(data.len() as u64) && !declared_warned {
            declared_warned = true;
            warnings.push(format!(
                "zstd declared content size {declared_cumulative} exceeds the decompression ratio budget for {} archive byte(s)",
                data.len()
            ));
        }
        if checksum {
            if content_known {
                if let Some(stored) = data
                    .get(at..at + 4)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                {
                    let expected = ((xxh64(&known_content, 0) >> 11) & 0xffff_ffff) as u32;
                    if stored != expected {
                        warnings
                            .push("zstd content checksum does not match the content".to_string());
                    }
                }
            } else {
                warnings.push(
                    "zstd content checksum present but not verified here (compressed blocks)"
                        .to_string(),
                );
            }
            at += 4;
        }
        if at > data.len() {
            warnings.push("truncated zstd frame: content checksum is cut short".to_string());
            pos = data.len();
            break;
        }
        frames += 1;
        pos = at;
    }
    if skippable > 0 {
        warnings.push(format!(
            "{skippable} skippable zstd frame(s) carrying {skippable_bytes} hidden byte(s) (skipped by readers, not part of the file)"
        ));
    }
    if frames > 1 {
        warnings.push(format!(
            "concatenated zstd stream: {frames} frames decoded as one file"
        ));
    }
    if (frames >= 1 || skippable >= 1) && pos < data.len() {
        warnings.push(format!(
            "{} trailing byte(s) after the last zstd frame (not part of the file)",
            data.len() - pos
        ));
    }
    warnings
}

/// Stream/package shape facts beyond the listing, for every
/// format that has them: cabinet set/trailing/alias, LZ4 and
/// zstd skippable/concatenated frames, gzip concatenated
/// members/trailing bytes. One entry point so open, probe,
/// package lines, convert warnings, and strict audit all
/// name the same shapes.
/// XZ stream shape: concatenated streams (decoded as one
/// file) and stream padding. A later stream header is
/// judged by magic + stream-flags CRC32, so compressed
/// payload bytes merely containing the magic do not count.
pub(crate) fn xz_shape_warnings(data: &[u8]) -> Vec<String> {
    const MAGIC: &[u8] = &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];
    let mut streams = 0usize;
    let mut pos = 0usize;
    let mut warnings = Vec::new();
    let mut header_flags: Option<[u8; 2]> = None;
    let mut magic_positions: Vec<usize> = Vec::new();
    // A stream magic at offset 0 with a bad header CRC is
    // a corrupt header, not "no stream here".
    if data.len() >= 12
        && &data[..6] == MAGIC
        && crate::strict::crc32(&data[6..8]) != u32::from_le_bytes(data[8..12].try_into().unwrap())
    {
        warnings.push("xz stream header CRC32 does not match the stream flags".to_string());
    }
    while pos + 12 <= data.len() {
        if &data[pos..pos + 6] == MAGIC
            && crate::strict::crc32(&data[pos + 6..pos + 8])
                == u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap())
        {
            streams += 1;
            // Retain only the first positions plus the last
            // (index tiling): a magic flood must not make
            // the padding scan quadratic or the position
            // list unbounded.
            if magic_positions.len() < 64 {
                magic_positions.push(pos);
            } else if let Some(last) = magic_positions.last_mut() {
                *last = pos;
            }
            // Stream flags: first byte reserved-zero, second
            // is the check type (0 none, 1 CRC32, 4 CRC64,
            // 0x0a SHA-256); anything else is reserved.
            let flags = [data[pos + 6], data[pos + 7]];
            if header_flags.is_none() {
                header_flags = Some(flags);
            }
            if flags[0] != 0 || !matches!(flags[1], 0 | 1 | 4 | 0x0a) {
                warnings.push(format!(
                    "xz stream flags {flags:02x?} set reserved bits or an unassigned check type"
                ));
            }
            pos += 12;
        } else {
            pos += 1;
        }
    }
    if streams > 1 {
        warnings.push(format!(
            "concatenated xz stream: {streams} streams decoded as one file"
        ));
    }
    // Trailing bytes: the stream footer (CRC32, backward
    // size, flags, "YZ") ends the last stream; zero
    // padding to a 4-byte boundary may follow, nothing
    // else. A footer candidate must carry its own CRC,
    // repeat the header stream flags, and its backward
    // size must land on a CRC-valid index — a forged
    // footer appended after garbage otherwise hides the
    // trailing bytes from the reverse scan.
    if streams >= 1 && data.len() >= 32 {
        let mut footer_end = None;
        let mut footer_warned = false;
        for at in (12..=data.len() - 12).rev() {
            if &data[at + 10..at + 12] != b"YZ"
                || crate::strict::crc32(&data[at + 4..at + 10])
                    != u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
            {
                continue;
            }
            let flags = [data[at + 8], data[at + 9]];
            let backward = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
            let index_size = (backward + 1) * 4;
            let index_ok = at
                .checked_sub(index_size)
                .filter(|&start| start >= 12 && index_size >= 8)
                .is_some_and(|start| {
                    data[start] == 0
                        && crate::strict::crc32(&data[start..at - 4])
                            == u32::from_le_bytes(data[at - 4..at].try_into().unwrap())
                });
            if header_flags.is_some_and(|h| h != flags) {
                if !footer_warned {
                    warnings
                        .push("xz footer stream flags disagree with the stream header".to_string());
                    footer_warned = true;
                }
                continue;
            }
            if !index_ok {
                if !footer_warned {
                    warnings.push(
                        "xz footer backward size does not describe a valid index".to_string(),
                    );
                    footer_warned = true;
                }
                continue;
            }
            footer_end = Some(at + 12);
            break;
        }
        if let Some(end) = footer_end {
            let trailing = &data[end..];
            let padding_ok = trailing.len() % 4 == 0 && trailing.iter().all(|&b| b == 0);
            if !trailing.is_empty() && !padding_ok {
                warnings.push(format!(
                    "{} trailing byte(s) after the last xz stream (not part of the file)",
                    trailing.len()
                ));
            }
        } else if !footer_warned {
            warnings.push("truncated xz stream: no valid index/footer ends the stream".to_string());
        }
    }
    // Block header of the first stream: size indicator,
    // flags (compressed/uncompressed size present, filter
    // count), filter ids/props, zero padding, CRC32. An
    // unknown filter or a CRC lie was silent at probe time
    // and only refused at decode.
    if streams >= 1 && data.len() > 12 && data[12] != 0 {
        let header_size = (data[12] as usize + 1) * 4;
        if let Some(header) = data.get(12..12 + header_size) {
            if header_size >= 8 {
                let stored = u32::from_le_bytes(header[header_size - 4..].try_into().unwrap());
                if crate::strict::crc32(&header[..header_size - 4]) != stored {
                    warnings
                        .push("xz block header CRC32 does not match the block header".to_string());
                }
            }
            let flags = header.get(1).copied().unwrap_or(0);
            if flags & 0x3c != 0 {
                warnings.push(format!(
                    "xz block header flags {flags:#04x} set reserved bits"
                ));
            }
            let filter_count = (flags & 0x03) as usize + 1;
            let mut at = 2usize;
            let noncanonical_vli = std::cell::Cell::new(false);
            let read_vli = |header: &[u8], at: &mut usize| -> Option<u64> {
                let mut value: u64 = 0;
                let mut shift = 0u32;
                let mut bytes = 0usize;
                loop {
                    let byte = *header.get(*at)?;
                    *at += 1;
                    bytes += 1;
                    if shift >= 63 {
                        return None;
                    }
                    value |= ((byte & 0x7f) as u64) << shift;
                    shift += 7;
                    if byte & 0x80 == 0 {
                        if bytes > 1 && byte == 0 {
                            noncanonical_vli.set(true);
                        }
                        return Some(value);
                    }
                }
            };
            let declared_compressed = if flags & 0x40 != 0 {
                read_vli(header, &mut at)
            } else {
                None
            };
            let declared_uncompressed = if flags & 0x80 != 0 {
                read_vli(header, &mut at)
            } else {
                None
            };
            if declared_compressed == Some(0) {
                warnings.push(
                    "xz block header compressed size is zero (declared block size lie)".to_string(),
                );
            }
            if declared_uncompressed == Some(0) {
                warnings.push(
                    "xz block header uncompressed size is zero (declared block size lie)"
                        .to_string(),
                );
            }
            if let Some(size) = declared_compressed {
                if size > data.len() as u64 {
                    warnings.push(format!(
                        "xz block header compressed size {size} runs past end of file ({} byte(s) present)",
                        data.len()
                    ));
                }
            }
            if let Some(size) = declared_uncompressed {
                if size > wrapper_decode_cap(data.len() as u64) {
                    warnings.push(format!(
                        "xz block header uncompressed size {size} exceeds the decompression ratio budget for {} archive byte(s)",
                        data.len()
                    ));
                }
            }
            let mut seen_filters: Vec<u64> = Vec::new();
            for filter_index in 0..filter_count {
                let Some(filter_id) = read_vli(header, &mut at) else {
                    break;
                };
                if seen_filters.contains(&filter_id) {
                    warnings.push(format!(
                        "xz block header repeats duplicate filter id {filter_id:#x} in one chain"
                    ));
                }
                seen_filters.push(filter_id);
                if filter_id == 0x21 && filter_index + 1 < filter_count {
                    warnings.push("xz LZMA2 filter is not last in the filter chain".to_string());
                }
                // Delta, BCJ family, ARM64, LZMA2, LZMA1.
                if !matches!(filter_id, 0x01 | 0x04..=0x0a | 0x21 | 0x4000_0000_0000_0001) {
                    warnings.push(format!(
                        "xz block header names unknown filter id {filter_id:#x}"
                    ));
                }
                let Some(props_size) = read_vli(header, &mut at) else {
                    break;
                };
                let props = header
                    .get(at..at.saturating_add(props_size as usize))
                    .unwrap_or(&[]);
                // LZMA2 dictionary-size property is 0-40;
                // Delta distance property is 0-15. Reserved
                // values are refused by decoders but were
                // skipped here.
                if filter_id == 0x21 && (props_size != 1 || props.first().is_some_and(|&b| b > 40))
                {
                    warnings.push(format!(
                        "xz LZMA2 filter properties {props:02x?} carry a reserved dictionary-size value"
                    ));
                }
                if filter_id == 0x01 && (props_size != 1 || props.first().is_some_and(|&b| b > 15))
                {
                    warnings.push(format!(
                        "xz Delta filter properties {props:02x?} carry a reserved distance value"
                    ));
                }
                // BCJ family properties are an optional
                // 4-byte start offset, never longer; LZMA1
                // properties are lc/lp/pb (<= 224) plus a
                // 4-byte dictionary size.
                if (0x04..=0x0a).contains(&filter_id) && props_size > 4 {
                    warnings.push(format!(
                        "xz BCJ filter properties are {props_size} byte(s), past the 4-byte start offset"
                    ));
                }
                if filter_id == 0x4000_0000_0000_0001
                    && (props_size != 5 || props.first().is_some_and(|&b| b > 224))
                {
                    warnings.push(format!(
                        "xz LZMA1 filter properties {props:02x?} carry a reserved lc/lp/pb value"
                    ));
                }
                if at.saturating_add(props_size as usize) > header.len().saturating_sub(4) {
                    warnings.push("xz filter properties run past the block header end".to_string());
                }
                at = at.saturating_add(props_size as usize);
            }
            if noncanonical_vli.get() {
                warnings.push(
                    "xz block header uses a non-canonical variable-length integer".to_string(),
                );
            }
            if at < header_size.saturating_sub(4)
                && header[at..header_size - 4].iter().any(|&b| b != 0)
            {
                warnings.push("xz block header padding is non-zero".to_string());
            }
        }
    }
    // Index validation beyond its CRC: canonical VLIs,
    // record count, zero padding, declared uncompressed
    // total against the ratio budget.
    if streams >= 1 && data.len() >= 32 {
        let at = data.len() - 12;
        // Only judge the index when the file actually ends
        // with this stream's footer (trailing/padding
        // shapes are judged above).
        if &data[at + 10..at + 12] == b"YZ"
            && crate::strict::crc32(&data[at + 4..at + 10])
                == u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
        {
            let backward = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap()) as usize;
            let index_size = (backward + 1) * 4;
            if let Some(start) = at.checked_sub(index_size).filter(|&st| st >= 12) {
                if data[start] == 0
                    && crate::strict::crc32(&data[start..at - 4])
                        == u32::from_le_bytes(data[at - 4..at].try_into().unwrap())
                {
                    let mut pos = start + 1;
                    let mut noncanonical = false;
                    let mut read_vli = |pos: &mut usize| -> Option<u64> {
                        let mut value: u64 = 0;
                        let mut shift = 0u32;
                        let mut bytes = 0usize;
                        loop {
                            let byte = *data.get(*pos)?;
                            *pos += 1;
                            bytes += 1;
                            if shift >= 63 {
                                return None;
                            }
                            value |= ((byte & 0x7f) as u64) << shift;
                            shift += 7;
                            if byte & 0x80 == 0 {
                                // Canonical VLI: the most
                                // significant group is never
                                // zero in a multi-byte form.
                                if bytes > 1 && byte == 0 {
                                    noncanonical = true;
                                }
                                return Some(value);
                            }
                        }
                    };
                    if let Some(records) = read_vli(&mut pos) {
                        if records == 0 && start > 12 {
                            warnings.push(
                                "xz index declares zero records but block data precedes it"
                                    .to_string(),
                            );
                        }
                        let mut declared: u64 = 0;
                        let mut padded_total: u64 = 0;
                        let mut records_read: u64 = 0;
                        for _ in 0..records.min(1_000_000) {
                            let Some(unpadded) = read_vli(&mut pos) else {
                                break;
                            };
                            match read_vli(&mut pos) {
                                Some(uncompressed) => {
                                    declared = declared.saturating_add(uncompressed);
                                    padded_total = padded_total
                                        .saturating_add(unpadded.div_ceil(4).saturating_mul(4));
                                    records_read += 1;
                                }
                                None => break,
                            }
                        }
                        // The records' unpadded sizes, padded
                        // to 4, must tile the block region
                        // between this stream's header and
                        // its index; a lying record hid
                        // block extent from every reader
                        // that trusts the index.
                        if records_read == records && records > 0 {
                            let stream_start = magic_positions.last().copied().unwrap_or(0);
                            let region = start.saturating_sub(stream_start + 12) as u64;
                            if padded_total != region {
                                warnings.push(format!(
                                    "xz index unpadded size total {padded_total} does not tile the {region} block byte(s) before the index"
                                ));
                            }
                        }
                        if noncanonical {
                            warnings.push(
                                "xz index uses a non-canonical variable-length integer".to_string(),
                            );
                        }
                        if pos < at - 4 && data[pos..at - 4].iter().any(|&b| b != 0) {
                            warnings.push("xz index padding is non-zero".to_string());
                        }
                        // Cumulative over concatenated
                        // streams, not only this index.
                        let cumulative =
                            declared_uncompressed_size(ArchiveKind::Core(ArchiveFormat::Xz), data)
                                .unwrap_or(declared)
                                .max(declared);
                        if cumulative > wrapper_decode_cap(data.len() as u64) {
                            warnings.push(format!(
                                "xz declared uncompressed size {cumulative} exceeds the decompression ratio budget for {} archive byte(s)",
                                data.len()
                            ));
                        }
                    }
                }
            }
        }
    }
    // Stream padding between concatenated streams: zero
    // bytes to a 4-byte boundary, nothing else. The footer
    // search is bounded to a window before each magic: a
    // footer further back means the bytes between are not
    // padding, and re-walking the whole file per magic
    // was quadratic on a magic flood.
    for &magic_at in magic_positions.iter().skip(1) {
        // Find the preceding stream footer (valid CRC).
        let mut footer_end = None;
        if magic_at >= 12 {
            let window_start = magic_at.saturating_sub(64 * 1024).max(12);
            for at in (window_start..=magic_at - 12).rev() {
                if &data[at + 10..at + 12] == b"YZ"
                    && crate::strict::crc32(&data[at + 4..at + 10])
                        == u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
                {
                    footer_end = Some(at + 12);
                    break;
                }
            }
        }
        if let Some(end) = footer_end {
            let padding = &data[end..magic_at];
            if !padding.is_empty() && !(padding.len() % 4 == 0 && padding.iter().all(|&b| b == 0)) {
                warnings.push(format!(
                    "xz stream padding between streams is {} byte(s) and not zero padding to a 4-byte boundary",
                    padding.len()
                ));
            }
        }
    }
    // One warning per hostile stream over a magic flood
    // flooded every surface; cap with the tail counted.
    const MAX_SHAPE_WARNINGS: usize = 32;
    if warnings.len() > MAX_SHAPE_WARNINGS {
        let more = warnings.len() - MAX_SHAPE_WARNINGS;
        warnings.truncate(MAX_SHAPE_WARNINGS);
        warnings.push(format!(
            "... and {more} more xz shape warning(s) (truncated)"
        ));
    }
    warnings
}

/// Bzip2 stream shape: concatenated streams decoded as
/// one file. A later header is `BZh[1-9]` followed by the
/// block magic, so payload bytes do not count.
pub(crate) fn bzip2_shape_warnings(data: &[u8]) -> Vec<String> {
    const BLOCK_MAGIC: &[u8] = &[0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
    const EOS_MAGIC: &[u8] = &[0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
    let mut streams = 0usize;
    let mut pos = 0usize;
    let mut warnings = Vec::new();
    if data.len() >= 4 && &data[..3] == b"BZh" && !(b'1'..=b'9').contains(&data[3]) {
        warnings.push(format!(
            "bzip2 header level {:?} is not 1-9 (invalid block size digit)",
            data[3] as char
        ));
    }
    while pos + 10 <= data.len() {
        // An empty stream carries only the EOS magic after
        // its header; counting block magic alone called
        // concatenated empty streams zero streams.
        if &data[pos..pos + 3] == b"BZh"
            && data[pos + 3].is_ascii_digit()
            && data[pos + 3] != b'0'
            && (&data[pos + 4..pos + 10] == BLOCK_MAGIC || &data[pos + 4..pos + 10] == EOS_MAGIC)
        {
            streams += 1;
            // Randomised-block bit: after the 48-bit block
            // magic and 32-bit block CRC of a byte-aligned
            // first block. Deprecated; readers split on
            // derandomising vs refusing.
            if &data[pos + 4..pos + 10] == BLOCK_MAGIC
                && data.get(pos + 14).is_some_and(|b| b & 0x80 != 0)
            {
                warnings.push(
                    "bzip2 randomised block bit set (deprecated; readers split on it)".to_string(),
                );
            }
            // origPtr: 24 bits after the randomised bit,
            // must point inside the block (level * 100k).
            if &data[pos + 4..pos + 10] == BLOCK_MAGIC {
                if let Some(bytes) = data.get(pos + 14..pos + 18) {
                    let orig_ptr = (((bytes[0] & 0x7f) as u32) << 17)
                        | ((bytes[1] as u32) << 9)
                        | ((bytes[2] as u32) << 1)
                        | ((bytes[3] >> 7) as u32);
                    let block_max = (data[pos + 3] - b'0') as u32 * 100_000;
                    if orig_ptr >= block_max {
                        warnings.push(format!(
                            "bzip2 block pointer (origPtr {orig_ptr}) is outside the {block_max}-byte block"
                        ));
                    }
                }
            }
            pos += 10;
        } else {
            pos += 1;
        }
    }
    if streams > 1 {
        warnings.push(format!(
            "concatenated bzip2 stream: {streams} streams decoded as one file"
        ));
    }
    // Trailing bytes: the EOS magic is bit-aligned, so
    // scan for it at every bit offset (bounded: past the
    // cap the decoder's own refusal names the shape).
    // The stream ends 32 CRC bits after the EOS magic,
    // padded to a byte boundary.
    if streams >= 1 && data.len() <= 16 * 1024 * 1024 {
        let eos: u64 = 0x1772_4538_5090;
        let mut last_end = None;
        for byte in 0..data.len().saturating_sub(6) {
            let window = u64::from_be_bytes([
                data[byte],
                data[byte + 1],
                data[byte + 2],
                data[byte + 3],
                data[byte + 4],
                data[byte + 5],
                data[byte + 6],
                *data.get(byte + 7).unwrap_or(&0),
            ]);
            for shift in 0..8 {
                if (window >> (16 - shift)) & 0xffff_ffff_ffff == eos {
                    let end_bit = byte * 8 + shift + 48 + 32;
                    last_end = Some(end_bit.div_ceil(8));
                }
            }
        }
        if let Some(end) = last_end {
            if end < data.len() {
                warnings.push(format!(
                    "{} trailing byte(s) after the last bzip2 stream (not part of the file)",
                    data.len() - end
                ));
            }
        } else {
            warnings.push(
                "truncated bzip2 stream: no end-of-stream magic found (incomplete)".to_string(),
            );
        }
    }
    // Combined/block CRC verification for small streams:
    // the decoder checks them, the probe did not. Bounded
    // input so shape judging never becomes a decode bomb;
    // larger streams are the decoder's to judge at open.
    if streams >= 1 && data.len() <= 256 * 1024 {
        if let Err(e) = crabby_core::bzip2::decode_bzip2(data) {
            let text = e.to_string().to_lowercase();
            if text.contains("crc") || text.contains("checksum") {
                warnings.push("bzip2 combined CRC does not match the decoded blocks".to_string());
            } else {
                warnings.push(format!(
                    "bzip2 stream does not decode cleanly (invalid or truncated): {}",
                    sanitize_metadata_line(&e.to_string())
                ));
            }
        }
    }
    warnings
}

/// 7z stream shape: version, start-header CRC, and
/// trailing bytes past the declared next-header extent
/// (32 + next-header offset + size).
pub(crate) fn sevenzip_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    if data.len() < 32 || !data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return warnings;
    }
    if data[6] != 0 || data[7] > 4 {
        warnings.push(format!(
            "7z version {}.{} is not a known 0.x version",
            data[6], data[7]
        ));
    }
    let start_crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if crate::strict::crc32(&data[12..32]) != start_crc {
        warnings.push("7z start-header CRC32 does not match the next-header fields".to_string());
    }
    let next_offset = u64::from_le_bytes(data[12..20].try_into().unwrap());
    let next_size = u64::from_le_bytes(data[20..28].try_into().unwrap());
    if next_size == 0 {
        warnings
            .push("7z next header is empty (zero size): no header structure follows".to_string());
    }
    match 32u64
        .checked_add(next_offset)
        .and_then(|v| v.checked_add(next_size))
    {
        Some(extent) => {
            if extent < data.len() as u64 {
                warnings.push(format!(
                    "{} trailing byte(s) after the 7z archive extent (not part of the archive)",
                    data.len() as u64 - extent
                ));
            } else if extent > data.len() as u64 {
                warnings
                    .push("truncated 7z archive: next header runs past end of file".to_string());
            } else if next_size > 0 {
                // NextHeaderCRC (bytes 28..32) checks the
                // next-header bytes; it was never verified.
                let start = (32 + next_offset) as usize;
                if let Some(next_header) = data.get(start..extent as usize) {
                    let stored = u32::from_le_bytes(data[28..32].try_into().unwrap());
                    if crate::strict::crc32(next_header) != stored {
                        warnings.push(
                            "7z next-header CRC32 does not match the next header".to_string(),
                        );
                    }
                    if next_header.first() == Some(&0x17) && next_header.get(1) != Some(&0x04) {
                        warnings
                            .push("7z encoded header does not open with streamsinfo".to_string());
                    }
                    if !matches!(next_header.first(), Some(0x01) | Some(0x17)) {
                        warnings.push(format!(
                            "7z next header starts with unknown header id {:#04x}",
                            next_header.first().copied().unwrap_or(0)
                        ));
                    } else if next_header.first() == Some(&0x01) {
                        // Inner Header: MainStreamsInfo
                        // (0x04), FilesInfo (0x05), or End
                        // (0x00), and the structure ends
                        // with the End marker.
                        match next_header.get(1) {
                            None => warnings.push(
                                "7z inner header is truncated: no streams/files info or end marker"
                                    .to_string(),
                            ),
                            Some(&id) if !matches!(id, 0x00 | 0x04 | 0x05) => {
                                warnings.push(format!(
                                    "7z inner header starts with unknown header id {id:#04x} (not streamsinfo/filesinfo/end)"
                                ));
                            }
                            _ => {}
                        }
                        if next_header.len() > 1 && next_header.last() != Some(&0x00) {
                            warnings.push("7z inner header lacks its end marker".to_string());
                        }
                        // Second-level structure ids: a
                        // StreamsInfo must open with PackInfo/
                        // UnpackInfo/SubStreamsInfo, and a
                        // FilesInfo property walk must name
                        // only defined property ids with a
                        // plausible file count.
                        fn read7z(data: &[u8], at: &mut usize) -> Option<u64> {
                            let first = *data.get(*at)?;
                            *at += 1;
                            let mut mask = 0x80u8;
                            let mut value = 0u64;
                            for i in 0..8 {
                                if first & mask == 0 {
                                    value |= ((first & (mask - 1)) as u64) << (8 * i);
                                    return Some(value);
                                }
                                let byte = *data.get(*at)?;
                                *at += 1;
                                value |= (byte as u64) << (8 * i);
                                mask >>= 1;
                            }
                            Some(value)
                        }
                        match next_header.get(1) {
                            Some(&0x04) => {
                                if let Some(&sub) = next_header.get(2) {
                                    if !matches!(sub, 0x00 | 0x06 | 0x07 | 0x08) {
                                        warnings.push(format!(
                                            "7z streamsinfo opens with unknown sub-structure id {sub:#04x}"
                                        ));
                                    }
                                }
                            }
                            Some(&0x05) => {
                                let mut at = 2usize;
                                match read7z(next_header, &mut at) {
                                    Some(files) if files > 1_000_000 => {
                                        warnings.push(format!(
                                            "7z filesinfo declares {files} files, past the entry cap"
                                        ));
                                    }
                                    Some(files) => {
                                        let mut seen_props: Vec<u8> = Vec::new();
                                        for _ in 0..64 {
                                            let Some(&prop) = next_header.get(at) else {
                                                break;
                                            };
                                            at += 1;
                                            if prop == 0x00 {
                                                // A second section
                                                // after FilesInfo
                                                // (or MainStreamsInfo
                                                // after it) splits
                                                // readers on which
                                                // section counts.
                                                match next_header.get(at) {
                                                    Some(&0x05) => warnings.push(
                                                        "7z header carries a duplicate FilesInfo section"
                                                            .to_string(),
                                                    ),
                                                    Some(&0x04) => warnings.push(
                                                        "7z header carries MainStreamsInfo after FilesInfo (duplicate header section order)"
                                                            .to_string(),
                                                    ),
                                                    _ => {}
                                                }
                                                break;
                                            }
                                            if !matches!(prop, 0x0e..=0x19) {
                                                warnings.push(format!(
                                                    "7z filesinfo carries unknown property id {prop:#04x}"
                                                ));
                                                break;
                                            }
                                            if seen_props.contains(&prop) {
                                                warnings.push(format!(
                                                    "7z filesinfo repeats duplicate property id {prop:#04x}"
                                                ));
                                            }
                                            seen_props.push(prop);
                                            let Some(size) = read7z(next_header, &mut at) else {
                                                break;
                                            };
                                            if prop == 0x11 {
                                                // kName: external
                                                // byte, then UTF-16
                                                // names in-header.
                                                if files == 0 {
                                                    warnings.push(
                                                        "7z filesinfo declares zero files but carries a name property"
                                                            .to_string(),
                                                    );
                                                }
                                                match next_header.get(at) {
                                                    Some(&0) => {
                                                        if size == 0 || (size - 1) % 2 == 1 {
                                                            warnings.push(
                                                                "7z filesinfo name property is not whole UTF-16 code units"
                                                                    .to_string(),
                                                            );
                                                        } else if let Some(payload) =
                                                            next_header.get(
                                                                at + 1
                                                                    ..at
                                                                        + size as usize,
                                                            )
                                                        {
                                                            // Exactly
                                                            // NumFiles
                                                            // NUL-terminated
                                                            // UTF-16LE
                                                            // names, no
                                                            // empty name,
                                                            // no unpaired
                                                            // surrogate.
                                                            let units: Vec<u16> =
                                                                payload
                                                                    .chunks_exact(2)
                                                                    .map(|c| {
                                                                        u16::from_le_bytes([
                                                                            c[0], c[1],
                                                                        ])
                                                                    })
                                                                    .collect();
                                                            let mut names = 0u64;
                                                            let mut empty = false;
                                                            let mut run = 0usize;
                                                            let mut surrogate = false;
                                                            let mut i = 0usize;
                                                            while i < units.len() {
                                                                let u = units[i];
                                                                if (0xd800..0xdc00)
                                                                    .contains(&u)
                                                                {
                                                                    if units
                                                                        .get(i + 1)
                                                                        .is_some_and(|n| {
                                                                            (0xdc00..0xe000)
                                                                                .contains(n)
                                                                        })
                                                                    {
                                                                        i += 1;
                                                                        run += 1;
                                                                    } else {
                                                                        surrogate = true;
                                                                    }
                                                                } else if (0xdc00..0xe000)
                                                                    .contains(&u)
                                                                {
                                                                    surrogate = true;
                                                                }
                                                                if u == 0 {
                                                                    names += 1;
                                                                    if run == 0 {
                                                                        empty = true;
                                                                    }
                                                                    run = 0;
                                                                } else if !(0xdc00..0xe000)
                                                                    .contains(&u)
                                                                {
                                                                    run += 1;
                                                                }
                                                                i += 1;
                                                            }
                                                            if units.last() != Some(&0) {
                                                                warnings.push(
                                                                    "7z filesinfo name is not NUL-terminated"
                                                                        .to_string(),
                                                                );
                                                            } else if files > 0 && names != files {
                                                                warnings.push(format!(
                                                                    "7z filesinfo carries {names} name(s) for {files} declared file(s) (name count lie)"
                                                                ));
                                                            }
                                                            if empty && files > 0 {
                                                                warnings.push(
                                                                    "7z filesinfo carries an empty file name"
                                                                        .to_string(),
                                                                );
                                                            }
                                                            if surrogate {
                                                                warnings.push(
                                                                    "7z filesinfo name carries an unpaired UTF-16 surrogate"
                                                                        .to_string(),
                                                                );
                                                            }
                                                        }
                                                    }
                                                    Some(_) => warnings.push(
                                                        "7z filesinfo name property is external (names outside the header)"
                                                            .to_string(),
                                                    ),
                                                    None => {}
                                                }
                                            }
                                            // Fixed-shape properties:
                                            // bit vectors are
                                            // ceil(NumFiles/8);
                                            // all-defined time /
                                            // attribute vectors
                                            // are 1 + 8n / 1 + 4n.
                                            let payload = next_header
                                                .get(at..at.saturating_add(size as usize))
                                                .unwrap_or(&[]);
                                            if prop == 0x0e && size != files.div_ceil(8) {
                                                warnings.push(format!(
                                                    "7z filesinfo EmptyStream bit vector is {size} byte(s) for {files} file(s) (property size lie)"
                                                ));
                                            }
                                            if matches!(prop, 0x0f | 0x10)
                                                && size > files.div_ceil(8)
                                            {
                                                warnings.push(format!(
                                                    "7z filesinfo empty/anti bit vector is {size} byte(s) for {files} file(s) (property size lie)"
                                                ));
                                            }
                                            if matches!(prop, 0x12 | 0x13 | 0x14)
                                                && payload.first() == Some(&1)
                                                && payload.get(1) == Some(&0)
                                                && size != 2 + 8 * files
                                            {
                                                let label = match prop {
                                                    0x12 => "CTime",
                                                    0x13 => "ATime",
                                                    _ => "MTime",
                                                };
                                                warnings.push(format!(
                                                    "7z filesinfo {label} time property size {size} does not hold {files} timestamp(s)"
                                                ));
                                            }
                                            if prop == 0x15
                                                && payload.first() == Some(&1)
                                                && payload.get(1) == Some(&0)
                                                && size != 2 + 4 * files
                                            {
                                                warnings.push(format!(
                                                    "7z filesinfo WinAttrib attribute property size {size} does not hold {files} attribute(s)"
                                                ));
                                            }
                                            at = at.saturating_add(size as usize);
                                            if at > next_header.len() {
                                                warnings.push(
                                                    "7z filesinfo property runs past the header end"
                                                        .to_string(),
                                                );
                                                break;
                                            }
                                        }
                                    }
                                    None => warnings.push(
                                        "7z filesinfo is truncated: no file count".to_string(),
                                    ),
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        None => {
            warnings.push(
                "truncated 7z archive: next-header extent overflows (offset/size past end of file)"
                    .to_string(),
            );
        }
    }
    warnings
}

/// RAR stream shape: trailing bytes past the end block
/// (RAR5 type 5 / RAR4 0x7b), by a bounded block walk.
pub(crate) fn rar_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    // Vint with canonical-form judging: a multi-byte form
    // whose most significant group is zero is overlong.
    fn vint(data: &[u8], at: &mut usize, noncanonical: &mut bool) -> Option<u64> {
        let mut value: u64 = 0;
        let mut bytes = 0usize;
        for shift in (0..64).step_by(7) {
            let byte = *data.get(*at)?;
            *at += 1;
            bytes += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                if bytes > 1 && byte == 0 {
                    *noncanonical = true;
                }
                return Some(value);
            }
        }
        None
    }
    if data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        let mut at = 8usize;
        let mut saw_end = false;
        let mut saw_main = false;
        let mut first_block = true;
        let mut noncanonical = false;
        let mut declared_unpacked: u64 = 0;
        let mut declared_warned = false;
        for _ in 0..100_000 {
            let block_start = at;
            let Some(stored_crc) = data
                .get(at..at + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            else {
                break;
            };
            at += 4; // header CRC
            let Some(header_size) = vint(data, &mut at, &mut noncanonical) else {
                break;
            };
            let header_end = at.saturating_add(header_size as usize);
            if header_end > data.len() || header_size < 2 {
                break;
            }
            // Header CRC32 covers the header-size field
            // through the end of the header.
            if crate::strict::crc32(&data[block_start + 4..header_end]) != stored_crc {
                warnings.push("RAR header CRC32 does not match the block header".to_string());
            }
            let mut fields = at;
            let Some(header_type) = vint(data, &mut fields, &mut noncanonical) else {
                break;
            };
            let Some(flags) = vint(data, &mut fields, &mut noncanonical) else {
                break;
            };
            if !matches!(header_type, 1..=5) {
                warnings.push(format!(
                    "RAR unknown header type {header_type} (not main/file/service/encryption/end)"
                ));
            }
            if header_type == 4 {
                warnings.push(
                    "RAR encryption header present: archive headers are encrypted".to_string(),
                );
            }
            if flags & !0x007f != 0 {
                warnings.push(format!("RAR header flags {flags:#x} set reserved bits"));
            }
            if first_block && !matches!(header_type, 1 | 4) {
                warnings.push("RAR archive has no main header before its first block".to_string());
            }
            if header_type == 1 {
                if saw_main {
                    warnings.push("RAR archive carries a duplicate main header".to_string());
                }
                saw_main = true;
            }
            first_block = false;
            if matches!(header_type, 2 | 3) && flags & 0x0018 != 0 {
                warnings.push(
                    "RAR file header is split across volumes; this file alone may be incomplete"
                        .to_string(),
                );
            }
            let extra_size = if flags & 0x0001 != 0 {
                match vint(data, &mut fields, &mut noncanonical) {
                    Some(v) => Some(v),
                    None => break,
                }
            } else {
                None
            };
            let data_size = if flags & 0x0002 != 0 {
                match vint(data, &mut fields, &mut noncanonical) {
                    Some(v) => v as usize,
                    None => break,
                }
            } else {
                0
            };
            if header_type == 1 && data_size > 0 {
                warnings.push("RAR main header carries a data area".to_string());
            }
            if header_type == 5 && data_size > 0 {
                warnings.push("RAR end header carries a data area".to_string());
            }
            if let Some(extra) = extra_size {
                if extra > header_end.saturating_sub(fields) as u64 {
                    warnings.push(format!(
                        "RAR header extra area size {extra} runs past the header end"
                    ));
                } else if extra > 0 {
                    // Extra records (size, type, data)
                    // must tile the extra area exactly;
                    // a record overrunning it or a
                    // duplicate type splits readers.
                    let extra_start = header_end - extra as usize;
                    let mut at = extra_start;
                    let mut seen_types: Vec<u64> = Vec::new();
                    while at < header_end {
                        let record_at = at;
                        let Some(record_size) = vint(data, &mut at, &mut noncanonical) else {
                            break;
                        };
                        let record_end = at.saturating_add(record_size as usize);
                        if record_size == 0 || record_end > header_end {
                            warnings.push(format!(
                                "RAR extra record at {record_at} claims {record_size} byte(s) past the extra area end"
                            ));
                            break;
                        }
                        match vint(data, &mut at, &mut noncanonical) {
                            Some(record_type) if at <= record_end => {
                                if seen_types.contains(&record_type) {
                                    warnings.push(format!(
                                        "RAR header repeats duplicate extra record type {record_type:#x}"
                                    ));
                                }
                                seen_types.push(record_type);
                            }
                            _ => {
                                warnings.push(
                                    "RAR extra record type runs past its record end".to_string(),
                                );
                                break;
                            }
                        }
                        at = record_end;
                    }
                }
            }
            // Type-specific fields: main archive flags and
            // end flags name volume-set membership a
            // single-file listing otherwise hides.
            if header_type == 1 {
                if let Some(archive_flags) = vint(data, &mut fields, &mut noncanonical) {
                    if archive_flags & 0x01 != 0 {
                        warnings.push(
                            "RAR archive is one volume of a volume set; this file alone may be incomplete"
                                .to_string(),
                        );
                    }
                    if archive_flags & 0x10 != 0 {
                        warnings.push("RAR archive is locked".to_string());
                    }
                    if archive_flags & !0x1f != 0 {
                        warnings.push(format!(
                            "RAR main archive flags {archive_flags:#x} set reserved bits"
                        ));
                    }
                }
            }
            if matches!(header_type, 2 | 3) {
                // File/service header fields: file flags,
                // unpacked size, attributes, optional mtime
                // and data CRC, compression info, host OS,
                // name length, name. Reserved values and a
                // name length past the header were silent,
                // and the declared unpacked size was never
                // judged against the ratio budget.
                let fields_end = header_end
                    .saturating_sub(extra_size.unwrap_or(0) as usize)
                    .min(header_end);
                let mut f = fields;
                let parsed = (|| {
                    let file_flags = vint(data, &mut f, &mut noncanonical)?;
                    let unpacked = vint(data, &mut f, &mut noncanonical)?;
                    let _attributes = vint(data, &mut f, &mut noncanonical)?;
                    if file_flags & 0x02 != 0 {
                        f = f.checked_add(4)?;
                    }
                    let data_crc = if file_flags & 0x04 != 0 {
                        let crc = data
                            .get(f..f + 4)
                            .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                        f = f.checked_add(4)?;
                        crc
                    } else {
                        None
                    };
                    let compression = vint(data, &mut f, &mut noncanonical)?;
                    let host_os = vint(data, &mut f, &mut noncanonical)?;
                    let name_len = vint(data, &mut f, &mut noncanonical)?;
                    Some((
                        file_flags,
                        unpacked,
                        compression,
                        host_os,
                        name_len,
                        f,
                        data_crc,
                    ))
                })();
                if let Some((
                    file_flags,
                    unpacked,
                    compression,
                    host_os,
                    name_len,
                    name_at,
                    data_crc,
                )) = parsed
                {
                    if file_flags & !0x0f != 0 {
                        warnings.push(format!("RAR file flags {file_flags:#x} set reserved bits"));
                    }
                    let method = (compression >> 7) & 0x07;
                    if compression & 0x3f != 0 || method > 5 || compression >> 14 != 0 {
                        warnings.push(format!(
                            "RAR compression info {compression:#x} carries a reserved version/method value"
                        ));
                    }
                    if host_os > 1 {
                        warnings.push(format!(
                            "RAR file header host operating system {host_os} is unassigned"
                        ));
                    }
                    if name_at.saturating_add(name_len as usize) > fields_end || name_len > 4096 {
                        warnings.push("RAR file name length runs past the header end".to_string());
                    }
                    if name_len == 0 {
                        warnings.push("RAR file header name is empty".to_string());
                    } else if let Some(name_bytes) =
                        data.get(name_at..name_at.saturating_add(name_len as usize).min(fields_end))
                    {
                        if std::str::from_utf8(name_bytes).is_err() {
                            warnings.push("RAR file name is not valid UTF-8".to_string());
                        }
                    }
                    if file_flags & 0x01 != 0 && unpacked > 0 {
                        warnings.push(format!(
                            "RAR directory header declares {unpacked} unpacked byte(s)"
                        ));
                    }
                    if method == 0
                        && file_flags & 0x08 == 0
                        && file_flags & 0x01 == 0
                        && data_size as u64 != unpacked
                    {
                        warnings.push(format!(
                            "RAR stored file data area is {data_size} byte(s) but unpacked size is {unpacked} (store method size lie)"
                        ));
                    }
                    if file_flags & 0x01 != 0 && data_size > 0 {
                        warnings.push("RAR directory header carries data bytes".to_string());
                    }
                    // Stored data is the unpacked bytes:
                    // the declared data CRC32 is directly
                    // checkable and was never verified.
                    if method == 0 && file_flags & 0x09 == 0 && data_size as u64 == unpacked {
                        if let (Some(stored), Some(bytes)) = (
                            data_crc,
                            data.get(header_end..header_end.saturating_add(data_size)),
                        ) {
                            if crate::strict::crc32(bytes) != stored {
                                warnings.push(
                                    "RAR stored file data CRC32 does not match the stored bytes"
                                        .to_string(),
                                );
                            }
                        }
                    }
                    if name_at.saturating_add(name_len as usize) < fields_end {
                        warnings.push(format!(
                            "RAR file header fields do not fill the header ({} unaccounted byte(s) after the name)",
                            fields_end - name_at - name_len as usize
                        ));
                    }
                    if file_flags & 0x08 == 0 {
                        declared_unpacked = declared_unpacked.saturating_add(unpacked);
                        if !declared_warned
                            && declared_unpacked > wrapper_decode_cap(data.len() as u64)
                        {
                            declared_warned = true;
                            warnings.push(format!(
                                "RAR declared unpacked size {declared_unpacked} exceeds the decompression ratio budget for {} archive byte(s)",
                                data.len()
                            ));
                        }
                    }
                }
            }
            if header_type == 5 {
                if let Some(end_flags) = vint(data, &mut fields, &mut noncanonical) {
                    if end_flags & 0x01 != 0 {
                        warnings.push(
                            "RAR end block says more volumes follow; this file alone is incomplete"
                                .to_string(),
                        );
                    }
                    if end_flags & !0x03 != 0 {
                        warnings.push(format!("RAR end flags {end_flags:#x} set reserved bits"));
                    }
                }
            }
            let block_end = header_end.saturating_add(data_size);
            if block_end > data.len() || block_end <= block_start {
                break;
            }
            at = block_end;
            if header_type == 5 {
                saw_end = true;
                if at < data.len() {
                    warnings.push(format!(
                        "{} trailing byte(s) after the RAR end block (not part of the archive)",
                        data.len() - at
                    ));
                }
                break;
            }
        }
        if noncanonical {
            warnings.push(
                "RAR header uses a non-canonical variable-length integer (overlong vint)"
                    .to_string(),
            );
        }
        if !saw_end {
            warnings.push("truncated RAR archive: no end block found (incomplete)".to_string());
        }
    } else if data.starts_with(b"Rar!\x1a\x07\x00") {
        let mut at = 7usize;
        let mut saw_end = false;
        let mut saw_main = false;
        let mut first_block = true;
        for _ in 0..100_000 {
            if at + 7 > data.len() {
                break;
            }
            let stored_crc = u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
            let header_type = data[at + 2];
            let flags = u16::from_le_bytes(data[at + 3..at + 5].try_into().unwrap());
            let size = u16::from_le_bytes(data[at + 5..at + 7].try_into().unwrap()) as usize;
            if size < 7 || at + size > data.len() {
                break;
            }
            // HEAD_CRC is the low 16 bits of the CRC32 of
            // the header from HEAD_TYPE to its end.
            let actual = (crate::strict::crc32(&data[at + 2..at + size]) & 0xffff) as u16;
            if actual != stored_crc {
                warnings.push("RAR header CRC does not match the block header".to_string());
            }
            if !matches!(header_type, 0x73..=0x7b) {
                warnings.push(format!("RAR unknown header type {header_type:#04x}"));
            }
            if first_block && header_type != 0x73 {
                warnings.push("RAR archive has no main header before its first block".to_string());
            }
            first_block = false;
            if header_type == 0x73 {
                if saw_main {
                    warnings.push("RAR archive carries a duplicate main header".to_string());
                }
                saw_main = true;
                if size >= 13
                    && data
                        .get(at + 7..at + 13)
                        .is_some_and(|b| b.iter().any(|&x| x != 0))
                {
                    warnings.push("RAR main header reserved fields are non-zero".to_string());
                }
                if flags & 0x0001 != 0 {
                    warnings.push(
                        "RAR archive is one volume of a volume set; this file alone may be incomplete"
                            .to_string(),
                    );
                }
                if flags & 0x0004 != 0 {
                    warnings.push("RAR archive is locked".to_string());
                }
                if flags & 0x0080 != 0 {
                    warnings.push("RAR archive headers are encrypted".to_string());
                }
            }
            if header_type == 0x74 && flags & 0x0003 != 0 {
                warnings.push(
                    "RAR file header is split across volumes; this file alone may be incomplete"
                        .to_string(),
                );
            }
            if header_type == 0x74 && size < 32 {
                warnings.push(
                    "RAR file header is truncated (too short for its fixed fields)".to_string(),
                );
            }
            if header_type == 0x74 && size >= 32 {
                // File header fields after the common 7:
                // pack/unpacked sizes, host OS, CRC, time,
                // unpack version, method, name size,
                // attributes, optional high sizes, name.
                let f = at + 7;
                let host_os = data[f + 8];
                let unp_ver = data[f + 17];
                let method = data[f + 18];
                let name_size =
                    u16::from_le_bytes(data[f + 19..f + 21].try_into().unwrap()) as usize;
                if !(0x30..=0x35).contains(&method) {
                    warnings.push(format!(
                        "RAR file header method {method:#04x} is not store..best (0x30-0x35)"
                    ));
                }
                if host_os > 5 {
                    warnings.push(format!(
                        "RAR file header host operating system {host_os} is unassigned"
                    ));
                }
                if unp_ver > 29 {
                    warnings.push(format!(
                        "RAR file header unpack version {unp_ver} is unknown"
                    ));
                }
                let name_at = f + 25 + if flags & 0x0100 != 0 { 8 } else { 0 };
                if name_at.saturating_add(name_size) > at + size || name_size > 4096 {
                    warnings.push("RAR file name size runs past the header end".to_string());
                }
                if name_size == 0 {
                    warnings.push("RAR file header name is empty".to_string());
                }
                let pack_size = u32::from_le_bytes(data[f..f + 4].try_into().unwrap()) as u64;
                let unpacked_size =
                    u32::from_le_bytes(data[f + 4..f + 8].try_into().unwrap()) as u64;
                if flags & 0xe000 == 0xe000 && pack_size > 0 {
                    warnings.push("RAR directory header carries packed data bytes".to_string());
                }
                if method == 0x30
                    && flags & 0x0100 == 0
                    && flags & 0xe000 != 0xe000
                    && pack_size == unpacked_size
                {
                    let stored_crc = u32::from_le_bytes(data[f + 9..f + 13].try_into().unwrap());
                    if let Some(bytes) = data.get(at + size..at + size + pack_size as usize) {
                        if crate::strict::crc32(bytes) != stored_crc {
                            warnings.push(
                                "RAR stored file data CRC32 does not match the stored bytes"
                                    .to_string(),
                            );
                        }
                    }
                }
                if method == 0x30 && flags & 0x0100 == 0 && pack_size != unpacked_size {
                    warnings.push(format!(
                        "RAR stored file pack size {pack_size} does not equal unpacked size {unpacked_size} (store method size lie)"
                    ));
                }
            }
            if header_type == 0x7b && flags & 0x0001 != 0 {
                warnings.push(
                    "RAR end block says more volumes follow; this file alone is incomplete"
                        .to_string(),
                );
            }
            let add = if flags & 0x8000 != 0 {
                match data.get(at + 7..at + 11) {
                    Some(b) => u32::from_le_bytes(b.try_into().unwrap()) as usize,
                    None => break,
                }
            } else {
                0
            };
            let block_end = at.saturating_add(size).saturating_add(add);
            if block_end > data.len() || block_end <= at {
                break;
            }
            at = block_end;
            if header_type == 0x7b {
                saw_end = true;
                if at < data.len() {
                    warnings.push(format!(
                        "{} trailing byte(s) after the RAR end block (not part of the archive)",
                        data.len() - at
                    ));
                }
                break;
            }
        }
        if !saw_end {
            warnings.push("truncated RAR archive: no end block found (incomplete)".to_string());
        }
    }
    // One warning per hostile block over a 100k-block
    // archive flooded every surface; cap with tail counted.
    const MAX_SHAPE_WARNINGS: usize = 32;
    if warnings.len() > MAX_SHAPE_WARNINGS {
        let more = warnings.len() - MAX_SHAPE_WARNINGS;
        warnings.truncate(MAX_SHAPE_WARNINGS);
        warnings.push(format!(
            "... and {more} more RAR shape warning(s) (truncated)"
        ));
    }
    warnings
}

/// DEB member-layout shape: `debian-binary` first with a
/// known format version, one control and one data member
/// with known compression, no unknown members. The ar
/// walk alone called every layout plain.
pub(crate) fn deb_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    if !data.starts_with(b"!<arch>\n") {
        return warnings;
    }
    // Bounded member walk (name, body range).
    let mut members: Vec<(String, usize, usize)> = Vec::new();
    let mut pos = 8usize;
    while pos + 60 <= data.len() && members.len() <= 1024 {
        let header = &data[pos..pos + 60];
        if &header[58..60] != b"`\n" {
            break;
        }
        // ar header numeric fields (mtime/uid/gid decimal,
        // mode octal): readers split on garbage fields.
        let numeric = |field: &[u8], octal: bool| {
            let text = String::from_utf8_lossy(field);
            let text = text.trim();
            !text.is_empty()
                && text.bytes().all(|b| {
                    if octal {
                        (b'0'..=b'7').contains(&b)
                    } else {
                        b.is_ascii_digit()
                    }
                })
        };
        for (label, field, octal) in [
            ("mtime", &header[16..28], false),
            ("uid", &header[28..34], false),
            ("gid", &header[34..40], false),
            ("mode", &header[40..48], true),
        ] {
            if !numeric(field, octal) {
                warnings.push(format!(
                    "DEB member header field {label} is not a valid {} number",
                    if octal { "octal" } else { "decimal" }
                ));
            }
        }
        // Member mode semantics: package members are
        // regular files; setuid/setgid or a non-regular
        // type in the ar header is a planting shape.
        if let Ok(mode) = u32::from_str_radix(String::from_utf8_lossy(&header[40..48]).trim(), 8) {
            if mode & 0o6000 != 0 {
                warnings.push(format!("DEB member mode {mode:o} sets setuid/setgid bits"));
            }
            let kind_bits = mode & 0o170000;
            if kind_bits != 0 && kind_bits != 0o100000 {
                warnings.push(format!(
                    "DEB member mode {mode:o} is not a regular file mode"
                ));
            }
        }
        let name = String::from_utf8_lossy(&header[0..16])
            .trim()
            .trim_end_matches('/')
            .to_string();
        let size_text = String::from_utf8_lossy(&header[48..58]);
        let Ok(size) = size_text.trim().parse::<usize>() else {
            break;
        };
        let body_at = pos + 60;
        let Some(body_end) = body_at.checked_add(size).filter(|&e| e <= data.len()) else {
            break;
        };
        if size % 2 == 1 && data.get(body_end) != Some(&b'\n') {
            warnings.push("DEB member pad byte is not a newline".to_string());
        }
        members.push((name, body_at, body_end));
        pos = body_end + (size % 2);
    }
    let trailing_at = pos;
    if !members.iter().any(|(n, _, _)| n == "debian-binary") {
        return warnings;
    }
    if members
        .first()
        .is_some_and(|(n, _, _)| n != "debian-binary")
    {
        warnings.push(
            "DEB debian-binary member is not first (member order is not a package layout)"
                .to_string(),
        );
    }
    let mut seen: Vec<&str> = Vec::new();
    for (name, body_at, body_end) in &members {
        let base = name.as_str();
        let kind = if base == "debian-binary" {
            let version = String::from_utf8_lossy(&data[*body_at..*body_end]);
            if version != "2.0\n" && version != "2.0" {
                warnings.push(format!(
                    "DEB debian-binary format version {:?} is not exactly 2.0",
                    version.trim()
                ));
            }
            "debian-binary"
        } else if base.starts_with("control.tar") {
            if !matches!(
                base,
                "control.tar"
                    | "control.tar.gz"
                    | "control.tar.xz"
                    | "control.tar.bz2"
                    | "control.tar.zst"
                    | "control.tar.lzma"
            ) {
                warnings.push(format!(
                    "DEB control member {base:?} uses an unknown compression"
                ));
            }
            if body_at == body_end {
                warnings.push("DEB control member is empty".to_string());
            }
            "control"
        } else if base.starts_with("data.tar") {
            if !matches!(
                base,
                "data.tar"
                    | "data.tar.gz"
                    | "data.tar.xz"
                    | "data.tar.bz2"
                    | "data.tar.zst"
                    | "data.tar.lzma"
                    | "data.tar.lz4"
            ) {
                warnings.push(format!(
                    "DEB data member {base:?} uses an unknown compression"
                ));
            }
            if body_at == body_end {
                warnings.push("DEB data member is empty".to_string());
            }
            "data"
        } else if matches!(base, "_gpgbuilder" | "_gpgorigin" | "_gpgmaint") {
            if body_at == body_end {
                warnings.push("DEB signature member is empty".to_string());
            }
            "signature"
        } else {
            warnings.push(format!(
                "DEB unknown member {base:?} (not interpreted as package content)"
            ));
            "unknown"
        };
        if seen.contains(&kind) {
            warnings.push(format!(
                "DEB duplicate {kind} member {base:?} (readers split on which one counts)"
            ));
        }
        seen.push(kind);
    }
    if !seen.contains(&"control") {
        warnings.push("DEB package is missing its control.tar member".to_string());
    }
    if !seen.contains(&"data") {
        warnings.push("DEB package is missing its data.tar member".to_string());
    }
    let control_at = seen.iter().position(|k| *k == "control");
    let data_at = seen.iter().position(|k| *k == "data");
    if let (Some(control), Some(data)) = (control_at, data_at) {
        if data < control {
            warnings.push(
                "DEB data member precedes the control member (member order is not a package layout)"
                    .to_string(),
            );
        }
    }
    if trailing_at < data.len() {
        warnings.push(format!(
            "{} trailing byte(s) past the last DEB member (not part of the package)",
            data.len() - trailing_at
        ));
    }
    warnings
}

/// RPM lead shape: major version, package type, OS and
/// signature type, reserved bytes. Header metadata
/// judging starts after the lead; a forged lead was silent.
pub(crate) fn rpm_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    if data.len() < 96 || !data.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        return warnings;
    }
    if !matches!(data[4], 3 | 4) {
        warnings.push(format!("RPM lead major version {} is not 3 or 4", data[4]));
    }
    if data[5] != 0 {
        warnings.push(format!("RPM lead minor version {} is not 0", data[5]));
    }
    let arch_num = u16::from_be_bytes(data[8..10].try_into().unwrap());
    if !(1..=22).contains(&arch_num) && arch_num != 255 {
        warnings.push(format!(
            "RPM lead architecture number {arch_num} is unassigned"
        ));
    }
    let name_field = &data[10..76];
    match name_field.iter().position(|&b| b == 0) {
        None => warnings.push("RPM lead name field is not NUL-terminated".to_string()),
        Some(0) => warnings.push("RPM lead name field is empty".to_string()),
        Some(end) => {
            if !name_field[..end]
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' ')
            {
                warnings.push("RPM lead name field carries control/non-ASCII bytes".to_string());
            }
            if name_field[end + 1..].iter().any(|&b| b != 0) {
                warnings.push(
                    "RPM lead name field padding after the NUL is non-zero (hidden bytes)"
                        .to_string(),
                );
            }
            let name = &name_field[..end];
            if name.contains(&b'/')
                || name.contains(&b'\\')
                || name.first() == Some(&b' ')
                || name.last() == Some(&b' ')
                || name.first() == Some(&b'-')
                || name.first() == Some(&b'.')
                || name == b".."
            {
                warnings
                    .push("RPM lead name is not a package name (slash, backslash, or dot/dash/space edge)".to_string());
            }
        }
    }
    let lead_type = u16::from_be_bytes(data[6..8].try_into().unwrap());
    if lead_type > 1 {
        warnings.push(format!(
            "RPM lead type {lead_type} is not binary (0) or source (1)"
        ));
    }
    let os_num = u16::from_be_bytes(data[78..80].try_into().unwrap());
    if os_num > 21 {
        warnings.push(format!("RPM lead OS number {os_num} is unassigned"));
    }
    let sig_type = u16::from_be_bytes(data[80..82].try_into().unwrap());
    if sig_type != 5 {
        warnings.push(format!(
            "RPM lead signature type {sig_type} is not 5 (header signature)"
        ));
    }
    if data[82..96].iter().any(|&b| b != 0) {
        warnings.push("RPM lead reserved bytes are non-zero".to_string());
    }
    // The signature header follows the lead: magic, version,
    // reserved, index count, store size. A lead alone is not
    // a package, and a forged header extent hides the real
    // header/payload boundary.
    if data.len() == 96 {
        warnings.push("RPM signature header is missing (lead only)".to_string());
    } else if data.len() < 112 || &data[96..99] != [0x8e, 0xad, 0xe8] {
        warnings.push("RPM signature header magic is missing or truncated".to_string());
    } else {
        if data[99] != 1 {
            warnings.push(format!(
                "RPM signature header version {} is not 1",
                data[99]
            ));
        }
        if data[100..104].iter().any(|&b| b != 0) {
            warnings.push("RPM signature header reserved bytes are non-zero".to_string());
        }
        let nindex = u32::from_be_bytes(data[104..108].try_into().unwrap()) as u64;
        let hsize = u32::from_be_bytes(data[108..112].try_into().unwrap()) as u64;
        let extent = 112u64
            .saturating_add(nindex.saturating_mul(16))
            .saturating_add(hsize);
        if extent > data.len() as u64 {
            warnings.push(format!(
                "RPM signature header runs past end of file ({extent} byte(s) declared, {} present)",
                data.len()
            ));
        } else {
            // Index entries: assigned types only, offsets
            // and fixed-size extents inside the store, no
            // duplicate tags.
            let mut seen_tags: Vec<u32> = Vec::new();
            for i in 0..nindex.min(4096) {
                let at = 112 + (i as usize) * 16;
                let field =
                    |o: usize| u32::from_be_bytes(data[at + o..at + o + 4].try_into().unwrap());
                let (tag, ty, offset, count) = (field(0), field(4), field(8), field(12));
                if seen_tags.contains(&tag) {
                    warnings.push(format!("RPM duplicate signature index tag {tag}"));
                }
                seen_tags.push(tag);
                let unit = match ty {
                    0 | 1 | 2 | 6 | 7 | 8 | 9 => 1u64,
                    3 => 2,
                    4 => 4,
                    5 => 8,
                    _ => 0,
                };
                if unit == 0 {
                    warnings.push(format!(
                        "RPM signature index entry tag {tag} has unassigned type {ty}"
                    ));
                } else if count > 0
                    && (offset as u64).saturating_add((count as u64).saturating_mul(unit)) > hsize
                {
                    warnings.push(format!(
                        "RPM signature index entry tag {tag} runs past the signature store"
                    ));
                }
            }
            // The main header follows the signature header
            // padded to an 8-byte boundary; a package
            // ending there has no metadata or payload.
            let main_at = extent.div_ceil(8) * 8;
            if main_at >= data.len() as u64 {
                warnings.push("RPM main header is missing (signature header only)".to_string());
            } else if data.len() - (main_at as usize) < 3
                || &data[main_at as usize..main_at as usize + 3] != [0x8e, 0xad, 0xe8]
            {
                warnings.push("RPM main header magic is missing".to_string());
            }
        }
    }
    warnings
}

/// ISO 9660 shape: primary volume descriptor version and
/// declared volume size against the bytes present. The
/// container label alone called a truncated image plain.
pub(crate) fn iso_shape_warnings(data: &[u8]) -> Vec<String> {
    let mut warnings = Vec::new();
    const SECTOR: usize = 2048;
    if data.len() < 17 * SECTOR || &data[16 * SECTOR + 1..16 * SECTOR + 6] != b"CD001" {
        return warnings;
    }
    let at = 16 * SECTOR;
    if data[at] != 1 {
        warnings.push(format!(
            "ISO primary volume descriptor type {} is not 1",
            data[at]
        ));
    }
    if data[at + 6] != 1 {
        warnings.push(format!(
            "ISO volume descriptor version {} is not 1",
            data[at + 6]
        ));
    }
    let volume_blocks = u32::from_le_bytes(data[at + 80..at + 84].try_into().unwrap()) as u64;
    let volume_blocks_be = u32::from_be_bytes(data[at + 84..at + 88].try_into().unwrap()) as u64;
    if volume_blocks != volume_blocks_be {
        warnings.push("ISO volume size little/big-endian fields disagree".to_string());
    }
    let block_size = u16::from_le_bytes(data[at + 128..at + 130].try_into().unwrap()) as u64;
    let block_size_be = u16::from_be_bytes(data[at + 130..at + 132].try_into().unwrap()) as u64;
    if block_size != 0 && block_size_be != 0 && block_size != block_size_be {
        warnings.push("ISO logical block size little/big-endian fields disagree".to_string());
    }
    let path_table_size = u32::from_le_bytes(data[at + 132..at + 136].try_into().unwrap());
    let path_table_size_be = u32::from_be_bytes(data[at + 136..at + 140].try_into().unwrap());
    if path_table_size != 0 && path_table_size_be != 0 && path_table_size != path_table_size_be {
        warnings.push("ISO path table size little/big-endian fields disagree".to_string());
    }
    if data[at + 156] != 34 {
        warnings.push(
            "ISO primary volume descriptor root directory record is missing or malformed"
                .to_string(),
        );
    }
    if volume_blocks == 0 {
        warnings.push("ISO declared volume size is zero blocks".to_string());
    }
    if block_size != 0 && !block_size.is_power_of_two() {
        warnings.push(format!(
            "ISO logical block size {block_size} is not a power of two"
        ));
    }
    // Volume set size / sequence number, both-endian.
    let set_size = u16::from_le_bytes(data[at + 120..at + 122].try_into().unwrap());
    let set_size_be = u16::from_be_bytes(data[at + 122..at + 124].try_into().unwrap());
    let sequence = u16::from_le_bytes(data[at + 124..at + 126].try_into().unwrap());
    let sequence_be = u16::from_be_bytes(data[at + 126..at + 128].try_into().unwrap());
    if (set_size != 0 || set_size_be != 0) && set_size != set_size_be {
        warnings.push("ISO volume set size little/big-endian fields disagree".to_string());
    }
    if (sequence != 0 || sequence_be != 0) && sequence != sequence_be {
        warnings.push("ISO volume sequence little/big-endian fields disagree".to_string());
    }
    if set_size != 0 && sequence > set_size {
        warnings.push(format!(
            "ISO volume sequence {sequence} exceeds the volume set size {set_size}"
        ));
    }
    // Path table locations must land inside the volume.
    let path_loc = u32::from_le_bytes(data[at + 140..at + 144].try_into().unwrap()) as u64;
    let path_loc_be = u32::from_be_bytes(data[at + 148..at + 152].try_into().unwrap()) as u64;
    if path_loc != 0 && path_loc_be != 0 && path_loc != path_loc_be {
        warnings.push("ISO path table location little/big-endian fields disagree".to_string());
    }
    if volume_blocks > 0 && path_loc >= volume_blocks {
        warnings.push(format!(
            "ISO path table location {path_loc} is past the declared volume"
        ));
    }
    if block_size == 0 && block_size_be == 0 {
        warnings.push("ISO logical block size is zero".to_string());
    }
    if set_size == 0 && set_size_be == 0 {
        warnings.push("ISO volume set size is zero".to_string());
    }
    if sequence == 0 && sequence_be == 0 {
        warnings.push("ISO volume sequence number is zero".to_string());
    }
    if path_table_size == 0 && path_table_size_be == 0 {
        warnings.push("ISO path table size is zero".to_string());
    }
    if path_loc == 0 && path_loc_be == 0 {
        warnings.push("ISO path table location is zero".to_string());
    }
    let optional_path_loc = u32::from_le_bytes(data[at + 144..at + 148].try_into().unwrap()) as u64;
    let optional_path_loc_be =
        u32::from_be_bytes(data[at + 152..at + 156].try_into().unwrap()) as u64;
    if optional_path_loc != 0
        && optional_path_loc_be != 0
        && optional_path_loc != optional_path_loc_be
    {
        warnings
            .push("ISO optional path table location little/big-endian fields disagree".to_string());
    }
    if volume_blocks > 0
        && ((optional_path_loc != 0 && optional_path_loc >= volume_blocks)
            || (optional_path_loc_be != 0 && optional_path_loc_be >= volume_blocks))
    {
        warnings.push("ISO optional path table location is past the declared volume".to_string());
    }
    // Root directory record semantics beyond its length.
    if data[at + 156] == 34 {
        let root = at + 156;
        let extent = u32::from_le_bytes(data[root + 2..root + 6].try_into().unwrap()) as u64;
        let extent_be = u32::from_be_bytes(data[root + 6..root + 10].try_into().unwrap()) as u64;
        if extent != extent_be {
            warnings
                .push("ISO root directory extent little/big-endian fields disagree".to_string());
        }
        if volume_blocks > 0 && (extent == 0 || extent >= volume_blocks) {
            warnings.push(format!(
                "ISO root directory extent {extent} is outside the declared volume"
            ));
        }
        if data[root + 25] & 0x02 == 0 {
            warnings.push("ISO root directory record is not a directory".to_string());
        }
        if data[root + 32] != 1 || data[root + 33] != 0 {
            warnings.push("ISO root directory record name is not the root id".to_string());
        }
        let length = u32::from_le_bytes(data[root + 10..root + 14].try_into().unwrap());
        let length_be = u32::from_be_bytes(data[root + 14..root + 18].try_into().unwrap());
        if length != length_be {
            warnings
                .push("ISO root directory length little/big-endian fields disagree".to_string());
        }
        if data[root + 1] != 0 {
            warnings.push(
                "ISO root directory record extended attribute length is non-zero".to_string(),
            );
        }
        if data[root + 25] & 0x60 != 0 {
            warnings.push("ISO root directory flags set reserved file flag bits".to_string());
        }
        if data[root + 26] != 0 || data[root + 27] != 0 {
            warnings.push("ISO root directory record carries interleave unit/gap size".to_string());
        }
        let seq = u16::from_le_bytes(data[root + 28..root + 30].try_into().unwrap());
        let seq_be = u16::from_be_bytes(data[root + 30..root + 32].try_into().unwrap());
        if seq != seq_be {
            warnings.push(
                "ISO root directory volume sequence little/big-endian fields disagree".to_string(),
            );
        }
        // Recording date: 7 bytes, all-zero is unspecified.
        let date = &data[root + 18..root + 25];
        if date.iter().any(|&b| b != 0)
            && (!(1..=12).contains(&date[1])
                || !(1..=31).contains(&date[2])
                || date[3] > 23
                || date[4] > 59
                || date[5] > 60
                // GMT offset in 15-minute units, -48..=52
                // as a signed byte.
                || (date[6] > 52 && date[6] < 208))
        {
            warnings.push("ISO root directory recording date is invalid".to_string());
        }
    }
    // PVD dates are 16 ASCII digits plus a GMT offset byte;
    // an all-zero date is the unspecified spelling.
    for (label, offset) in [
        ("creation", 813usize),
        ("modification", 830),
        ("expiration", 847),
        ("effective", 864),
    ] {
        let field = &data[at + offset..at + offset + 16];
        if field.iter().all(|&b| b == b'0' || b == 0) {
            continue;
        }
        let digits = |range: std::ops::Range<usize>| -> Option<u32> {
            let text = std::str::from_utf8(&field[range]).ok()?;
            if text.bytes().all(|b| b.is_ascii_digit()) {
                text.parse().ok()
            } else {
                None
            }
        };
        let valid = matches!(
            (
                digits(4..6),
                digits(6..8),
                digits(8..10),
                digits(10..12),
                digits(12..14),
            ),
            (
                Some(1..=12),
                Some(1..=31),
                Some(0..=23),
                Some(0..=59),
                Some(0..=60)
            )
        ) && digits(0..4).is_some()
            && digits(14..16).is_some();
        if !valid {
            warnings.push(format!(
                "ISO primary volume descriptor {label} date is invalid"
            ));
        }
    }
    if data[at + 881] != 1 {
        warnings.push(format!(
            "ISO file structure version {} is not 1",
            data[at + 881]
        ));
    }
    // Unused PVD fields are zero in every writer.
    if data[at + 7] != 0
        || data[at + 882] != 0
        || data[at + 72..at + 80].iter().any(|&b| b != 0)
        || data[at + 88..at + 120].iter().any(|&b| b != 0)
    {
        warnings.push("ISO primary volume descriptor unused fields are non-zero".to_string());
    }
    if data[at + 1395..at + 2048].iter().any(|&b| b != 0) {
        warnings.push(
            "ISO primary volume descriptor reserved tail is non-zero (hidden bytes)".to_string(),
        );
    }
    // Descriptor set must end with a type-255 terminator
    // before the volume data area.
    let sectors_present = data.len() / SECTOR;
    let scan_end = sectors_present.min(17 + 256);
    let terminator_at = (17..scan_end).find(|sector| {
        let at = sector * SECTOR;
        data[at] == 255 && &data[at + 1..at + 6] == b"CD001"
    });
    let has_terminator = terminator_at.is_some();
    for sector in 17..terminator_at.unwrap_or(scan_end) {
        let desc = sector * SECTOR;
        if &data[desc + 1..desc + 6] == b"CD001" && !matches!(data[desc], 0 | 1 | 2 | 3) {
            warnings.push(format!("ISO unknown volume descriptor type {}", data[desc]));
        }
        if &data[desc + 1..desc + 6] == b"CD001" && data[desc] == 1 {
            warnings.push(
                "ISO duplicate primary volume descriptor (readers split on which one counts)"
                    .to_string(),
            );
        }
    }
    if let Some(sector) = terminator_at {
        if data[sector * SECTOR + 6] != 1 {
            warnings.push(format!(
                "ISO volume descriptor terminator version {} is not 1",
                data[sector * SECTOR + 6]
            ));
        }
    }
    if !has_terminator {
        warnings.push("ISO volume descriptor set has no terminator descriptor".to_string());
    }
    let block_size = if block_size == 0 { 2048 } else { block_size };
    if volume_blocks > 0 && volume_blocks.saturating_mul(block_size) < data.len() as u64 {
        warnings.push(format!(
            "{} trailing byte(s) past the declared ISO volume size (not part of the volume)",
            data.len() as u64 - volume_blocks.saturating_mul(block_size)
        ));
    }
    if volume_blocks > 0 && volume_blocks.saturating_mul(block_size) > data.len() as u64 {
        warnings.push(format!(
            "truncated ISO image: declared volume size {} byte(s) runs past the {} byte(s) present",
            volume_blocks.saturating_mul(block_size),
            data.len()
        ));
    }
    warnings
}

pub(crate) fn shape_warnings(kind: ArchiveKind, data: &[u8]) -> Vec<String> {
    match kind {
        ArchiveKind::Cab => cab_shape_warnings(data),
        ArchiveKind::Lz4 => lz4_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Gzip) => gzip_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Zstd) => zstd_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Xz) => xz_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Bzip2) => bzip2_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::SevenZip) => sevenzip_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Rar) => rar_shape_warnings(data),
        ArchiveKind::Deb => deb_shape_warnings(data),
        ArchiveKind::Rpm => rpm_shape_warnings(data),
        ArchiveKind::Core(ArchiveFormat::Iso) => iso_shape_warnings(data),
        _ => Vec::new(),
    }
}

/// Whether an entry is password-protected, as far as we can tell
/// without a password. `Unknown` is used where the format can hide
/// encryption behind data we do not parse (never silently `No`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Encryption {
    No,
    Yes,
    Unknown(&'static str),
}

impl Encryption {
    pub fn label(&self) -> &'static str {
        match self {
            Encryption::No => "-",
            Encryption::Yes => "Password",
            Encryption::Unknown(_) => "Unknown",
        }
    }
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Encryption::Yes)
    }
}

/// One row of the archive-contents table.
#[derive(Clone, Debug, PartialEq)]
pub struct EntryView {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub packed_size: Option<u64>,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    pub method: String,
    pub encryption: Encryption,
    /// Encrypted entry a password can actually decrypt (RAR5
    /// AES-256 / RAR4 AES-128 stored or compressed, solid
    /// included,
    /// 7z AES). ZIP
    /// decryptability is checked dynamically; undecryptable
    /// encryption never prompts.
    pub decryptable: bool,
    /// Link entries are refused at read/extract/convert time:
    /// every link, internal ones included, because a target
    /// that is internal today can chain through another link
    /// (or a later-extracted entry) to outside the destination,
    /// and no format here proves the whole chain stays inside.
    pub is_link: bool,
    /// "symlink" / "hardlink" when the format stores the kind
    /// (tar typeflag, ZIP/7z Unix mode), plain "link" when it
    /// does not (RAR redirection, cpio/ar/ISO target records).
    /// `None` for non-link entries.
    pub link_kind: Option<&'static str>,
    /// Stored link target when the listing carries one (tar,
    /// RAR, cpio/ar/ISO). ZIP/7z store a symlink's target as
    /// the entry *contents*, which listing does not decode, so
    /// it stays `None` — unknown, never invented.
    pub link_target: Option<String>,
    /// Special-file kind (device/fifo/socket/7z anti-item/unknown
    /// tar typeflag) when the entry is not a regular file, dir, or
    /// link. Special entries list only: read/extract/convert refuse
    /// them by name and never create device nodes or fifos, and
    /// stored permission bits (incl. setuid/setgid) are never
    /// applied to extracted files.
    pub special: Option<&'static str>,
    /// Stored CRC-32 when the format carries one (ZIP/7z/RAR).
    pub crc32: Option<u32>,
    /// Entry lives in a solid block/folder (7z solid, RAR solid).
    pub solid: bool,
    /// Entry is split across volumes (RAR). Readable when the
    /// doc holds the complete volume set (opened from disk);
    /// a lone volume's fragment lists but refuses on read.
    pub split: bool,
    /// Extra listing detail for the properties pane.
    pub detail: String,
}

impl EntryView {
    /// Link or special entry: listed, never read/extracted/converted.
    pub fn is_refused_kind(&self) -> bool {
        // A stored link kind/target beside is_link=false
        // is still a link claim: refused-kind surfaces
        // must not read it as a regular file.
        self.is_link
            || self.special.is_some()
            || self.link_kind.is_some()
            || self.link_target.is_some()
    }
    /// Directory entry carrying payload bytes extraction/
    /// conversion would silently drop: declared data, or a
    /// packed extent past empty-stream/crypto overhead with
    /// declared size 0 (stored payload hidden in a folder).
    pub(crate) fn dir_carries_payload(&self) -> bool {
        if !self.is_dir {
            return false;
        }
        if self.size > 0 {
            return true;
        }
        let overhead = if self.encryption == Encryption::No {
            // Method spelling is listing-controlled: a
            // lowercase/padded "stored" folder must not
            // earn the generic overhead allowance and
            // hide its payload under it.
            // Invisible-format/control suffixes do not
            // launder the spelling, and Copy is stored.
            let method: String = self
                .method
                .trim()
                .chars()
                .filter(|c| !c.is_control() && !is_invisible_format(*c))
                .collect();
            if method.eq_ignore_ascii_case("stored")
                || method.eq_ignore_ascii_case("copy")
                || method.eq_ignore_ascii_case("method 0")
                || method.eq_ignore_ascii_case("uncompressed")
                || method.eq_ignore_ascii_case("store")
                || method.eq_ignore_ascii_case("none")
            {
                0
            } else if method.eq_ignore_ascii_case("deflate")
                || method.eq_ignore_ascii_case("deflate64")
            {
                8
            } else {
                64
            }
        } else {
            64
        };
        self.packed_size.is_some_and(|packed| packed > overhead)
    }
    pub fn ratio_percent(&self) -> Option<f64> {
        // Directories/links/specials have no payload ratio
        // to quote, and a zero packed size beside declared
        // data is unknown/forged, not 0%.
        match self.packed_size {
            Some(p) if self.size > 0 && p > 0 && !self.is_dir && !self.is_refused_kind() => {
                Some(p as f64 * 100.0 / self.size as f64)
            }
            _ => None,
        }
    }
    /// Lexical escape class of this entry's link target, when
    /// it is a link with a stored target. Classification only
    /// names the refusal: internal links are refused too (see
    /// `is_link`), so this never widens what may extract.
    pub fn link_escape(&self) -> Option<LinkEscape> {
        if !self.is_link && self.link_kind.is_none() && self.link_target.is_none() {
            return None;
        }
        Some(match &self.link_target {
            Some(target) => classify_link_target(&self.name, self.link_kind, target),
            None => LinkEscape::Unknown,
        })
    }
    pub fn file_name(&self) -> &str {
        // Backslash is a separator in entry names too: a
        // `dir\\evil.txt` entry's file name is not its
        // whole path.
        self.name
            .trim_end_matches(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
            .rsplit(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
            .next()
            .unwrap_or(&self.name)
    }
}

/// Where a stored link target points, judged lexically
/// against the extraction root (no filesystem access: the
/// destination may not exist yet, and following anything to
/// decide would defeat the refusal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEscape {
    /// Absolute target (`/etc/passwd`, `C:\\evil`, UNC).
    Absolute,
    /// Relative target whose `..` components climb above the
    /// extraction root (`a/link -> ../../etc`, hardlink
    /// `../outside`).
    Escapes,
    /// Relative target that stays under the extraction root
    /// lexically. Still refused: it can chain through another
    /// link entry or a planted symlink to outside.
    Internal,
    /// No stored target to judge (ZIP/7z symlink contents are
    /// not decoded at listing, empty target).
    Unknown,
}

impl LinkEscape {
    pub fn label(&self) -> &'static str {
        match self {
            LinkEscape::Absolute => "absolute target",
            LinkEscape::Escapes => "target escapes the destination",
            LinkEscape::Internal => "internal target",
            LinkEscape::Unknown => "target not stored in the listing",
        }
    }
    /// Absolute or climbing out: the shapes that would write
    /// outside the destination if a link were ever created and
    /// then written through.
    pub fn escapes(self) -> bool {
        matches!(self, LinkEscape::Absolute | LinkEscape::Escapes)
    }
}

/// Classify `target` for a link entry named `entry_name`.
/// Symlink targets resolve relative to the entry's parent
/// directory; hardlink targets name another archive member
/// and resolve relative to the extraction root (tar/RAR
/// semantics), so the same `../x` escapes from a root hardlink
/// but is internal from `a/b/link`. Backslashes count as
/// separators (a Windows-created target must not smuggle
/// traversal past a Unix check, or vice versa).
pub fn classify_link_target(entry_name: &str, link_kind: Option<&str>, target: &str) -> LinkEscape {
    // A link that itself sits outside the root (absolute,
    // drive, or UNC entry name) is not internal however
    // shallow its target climbs.
    {
        let name = entry_name
            .replace('\\', "/")
            .replace(['\u{ff0f}', '\u{ff3c}', '\u{fe68}'], "/")
            .replace(['\u{ff1a}', '\u{fe55}'], ":");
        let bytes = name.as_bytes();
        if name.starts_with('/')
            || (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic())
        {
            return LinkEscape::Absolute;
        }
    }
    let target = target.trim();
    if target.is_empty() {
        return LinkEscape::Unknown;
    }
    // Home/environment/device spellings name a location
    // outside the destination however relative they look.
    if target == "~"
        || target.starts_with("~/")
        || target.starts_with("~\\")
        // `~user` home spellings name another account's
        // home however relative they look.
        || (target.starts_with('~')
            && target[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        // Environment expansion (`$HOME`, `$PWD/...`,
        // `$env:USERPROFILE`) and URI schemes
        // (`file:///etc/passwd`) are not relative paths.
        || (target.starts_with('$')
            && target[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '{'))
        || target.contains("://")
        || (target.starts_with('%')
            && target[1..].contains('%')
            && target
                .chars()
                .nth(1)
                .is_some_and(|c| c.is_ascii_alphabetic()))
    {
        return LinkEscape::Absolute;
    }
    let normalized = target
        .replace('\\', "/")
        .replace(['\u{ff0f}', '\u{ff3c}', '\u{fe68}'], "/")
        .replace(['\u{ff0e}', '\u{fe52}', '\u{2024}'], ".")
        .replace('\u{2025}', "..")
        .replace('\u{2026}', "...")
        .replace(['\u{ff1a}', '\u{fe55}'], ":");
    let bytes = normalized.as_bytes();
    if normalized.starts_with('/')
        || (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic())
    {
        return LinkEscape::Absolute;
    }
    // Control/bidi/format bytes in a stored target are
    // not a plain path any reader resolves the same
    // way, and an ADS colon component (`a.txt:evil`)
    // names a stream of another file on Windows, not
    // the internal file it spells. Neither is Internal.
    if target
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
        || normalized.split('/').any(|comp| comp.contains(':'))
    {
        return LinkEscape::Unknown;
    }
    // Kind spelling is listing-controlled: "Hardlink" /
    // "hard link" must not demote a root-relative
    // hardlink target to symlink-relative judging.
    let kind_norm: String = link_kind
        .map(|kind| {
            kind.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    // Unknown/generic kind may be a hardlink (RAR
    // redirection kind is not retained): judge
    // root-relative, the conservative depth, instead of
    // assuming symlink-relative and calling an escaping
    // hardlink target internal.
    let is_hardlink = !matches!(kind_norm.as_str(), "symlink" | "symboliclink" | "softlink");
    let mut depth: i64 = if is_hardlink {
        0
    } else {
        // Parent depth in destination components: `.`/`..`/
        // empty spellings in the entry's own name are not
        // depth a target can spend (an already-unsafe entry
        // name must not launder an escaping target), and
        // backslash is a separator here too.
        entry_name
            .trim_end_matches(['/', '\\'])
            .rsplit_once(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
            .map(|(parent, _)| {
                // Net depth: a `..` component in the
                // entry's own parent path spends depth
                // (`a/../b/link` lives at depth 1); an
                // already-unsafe entry name must not
                // launder an escaping target.
                let mut net: i64 = 0;
                for comp in parent.split(['/', '\\', '\u{ff0f}', '\u{ff3c}']) {
                    if comp.is_empty() {
                        continue;
                    }
                    if comp.trim_end_matches(['.', ' ']).is_empty() {
                        if comp.starts_with("..") {
                            net -= 1;
                        }
                    } else {
                        net += 1;
                    }
                }
                net
            })
            .unwrap_or(0)
    };
    if depth < 0 {
        // The link itself already sits above the root.
        return LinkEscape::Escapes;
    }
    for comp in normalized.split('/') {
        // Windows strips trailing dots/spaces per component:
        // `..`, `.. `, `...`, and `.. .` are all traversal
        // there (nothing but dots/spaces, at least two dots),
        // while `.` / `. ` stay put.
        if comp.is_empty() {
            continue;
        }
        let comp_trimmed = comp.trim_end_matches(|c: char| {
            c == '.'
                || c == ' '
                || matches!(
                    c,
                    '\u{00a0}' | '\u{1680}' | '\u{2000}'
                        ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                )
        });
        if comp_trimmed.is_empty() {
            if comp.starts_with("..") {
                depth -= 1;
                if depth < 0 {
                    return LinkEscape::Escapes;
                }
            }
            continue;
        }
        depth += 1;
    }
    LinkEscape::Internal
}

/// The one link refusal every path reports, naming kind,
/// target, and escape class so a user can tell a hostile
/// `/etc/passwd` symlink from a benign internal one — both
/// refused, for the chain reason on `EntryView::is_link`.
pub(crate) fn link_refusal(entry: &EntryView) -> ArchiveError {
    let kind = entry.link_kind.unwrap_or("link");
    let class = entry
        .link_escape()
        .map(|c| c.label())
        .unwrap_or("target not stored in the listing");
    match &entry.link_target {
        Some(target) => ArchiveError::UnsafePath(format!(
            "{} ({kind} entry to {target}; {class}; links are never read, extracted, or converted)",
            entry.name
        )),
        None => ArchiveError::UnsafePath(format!(
            "{} ({kind} entry; {class}; links are never read, extracted, or converted)",
            entry.name
        )),
    }
}

/// Judge a tar entry by its listed kind, not the (public,
/// forgeable) EntryView copy: links/specials refuse even
/// when forged as files, and a payload-free directory
/// reads as empty (convert/edit verify dirs this way)
/// while a payload-carrying one refuses.
fn tar_read_guard(
    listed: &crabby_core::tar::TarEntry,
    entry: &EntryView,
) -> Result<Option<Vec<u8>>> {
    use crabby_core::tar::TarKind;
    match listed.kind {
        TarKind::File => Ok(None),
        TarKind::Dir => {
            if listed.size > 0 || listed.stored_size > 0 {
                Err(ArchiveError::Invalid(
                    "directory entry carries data; reading it would hide the payload",
                ))
            } else {
                Ok(Some(Vec::new()))
            }
        }
        TarKind::Symlink | TarKind::Hardlink => Err(link_refusal(entry)),
        _ => Err(ArchiveError::UnsafePath(format!(
            "{} (special tar entry; special files list only)",
            entry.name
        ))),
    }
}

pub fn format_label(format: ArchiveFormat) -> &'static str {
    match format {
        ArchiveFormat::Zip => "ZIP",
        ArchiveFormat::Tar => "TAR",
        ArchiveFormat::Gzip => "gzip",
        ArchiveFormat::Xz => "xz",
        ArchiveFormat::Bzip2 => "bzip2",
        ArchiveFormat::Zstd => "zstd",
        ArchiveFormat::SevenZip => "7z",
        ArchiveFormat::Rar => "RAR",
        ArchiveFormat::Ar => "ar",
        ArchiveFormat::Cpio => "cpio",
        ArchiveFormat::Iso => "ISO",
    }
}

/// What an opened archive actually is. Core's [`ArchiveFormat`]
/// has no variants for Cabinet, LZ4, RPM, or Debian packages
/// (core's `detect_format` docs leave adding them to this
/// lane), so the app layer carries them here instead of
/// mislabeling a `.cab` as some core format it is not.
/// `Core` wraps every format core names; the other variants
/// are read-only containers/streams decoded through core's
/// `cab` / `lz4` / `rpm` / `deb` readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveKind {
    Core(ArchiveFormat),
    /// Microsoft Cabinet (`.cab`): stored/MSZIP folders read;
    /// Quantum/LZX/continued-across-cabinets entries list only.
    Cab,
    /// LZ4 frame stream (`.lz4` / `.tar.lz4`), single-file or
    /// tar-wrapping like the other wrapper codecs.
    Lz4,
    /// RPM package: entries are the cpio payload's.
    Rpm,
    /// Debian package: entries are the `data.tar.*` payload's.
    Deb,
}

impl ArchiveKind {
    pub fn label(self) -> &'static str {
        match self {
            ArchiveKind::Core(format) => format_label(format),
            ArchiveKind::Cab => "CAB",
            ArchiveKind::Lz4 => "LZ4",
            ArchiveKind::Rpm => "RPM",
            ArchiveKind::Deb => "DEB",
        }
    }
    /// The core format, when core has a variant for this kind.
    pub fn core_format(self) -> Option<ArchiveFormat> {
        match self {
            ArchiveKind::Core(format) => Some(format),
            _ => None,
        }
    }
    /// Detect by magic, package containers before the generic
    /// container they are built from (a `.deb` is an `ar`
    /// archive; it must not list as one).
    pub fn detect(data: &[u8]) -> Option<Self> {
        // Skippable-frame magic is shared by LZ4 and zstd:
        // walk skippable frames and let the first real
        // frame decide, or a seekable zstd stream starting
        // with metadata misdetects as LZ4 and fails to open.
        if data.len() >= 8 {
            let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
            if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
                let mut pos = 0usize;
                loop {
                    let Some(head) = data.get(pos..pos + 8) else {
                        break;
                    };
                    let m = u32::from_le_bytes(head[0..4].try_into().unwrap());
                    if !(0x184D_2A50..=0x184D_2A5F).contains(&m) {
                        break;
                    }
                    let size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                    match (pos + 8).checked_add(size).filter(|&e| e <= data.len()) {
                        Some(end) => pos = end,
                        None => break,
                    }
                    if let Some(next) = data.get(pos..pos + 4) {
                        if next == [0x28, 0xb5, 0x2f, 0xfd] {
                            return Some(ArchiveKind::Core(ArchiveFormat::Zstd));
                        }
                    }
                }
            }
        }
        if crabby_core::cab::is_cab(data) {
            Some(ArchiveKind::Cab)
        } else if crabby_core::deb::is_deb(data) {
            Some(ArchiveKind::Deb)
        } else if crabby_core::rpm::is_rpm(data) {
            Some(ArchiveKind::Rpm)
        } else if crabby_core::lz4::is_lz4(data) {
            Some(ArchiveKind::Lz4)
        } else {
            detect_format(data).map(ArchiveKind::Core)
        }
    }
}

fn zip_method_label(method: u16) -> String {
    match method {
        0 => "Stored".into(),
        8 => "Deflate".into(),
        9 => "Deflate64".into(),
        12 => "bzip2".into(),
        14 => "LZMA".into(),
        93 => "zstd".into(),
        95 => "xz".into(),
        99 => "AES".into(),
        other => format!("Method {other}"),
    }
}

/// An opened archive: bytes retained so entries can be read/tested/
/// extracted without re-opening the file.
#[derive(Clone)]
pub struct ArchiveDoc {
    pub path: Option<PathBuf>,
    pub display_name: String,
    pub format: ArchiveKind,
    pub entries: Vec<EntryView>,
    pub archive_size: u64,
    /// Number of volume files in the set this doc was opened
    /// from (1 for ordinary archives and byte-opened docs).
    pub volume_count: usize,
    /// Structural probe (ZIP64/multi-disk/split/TAR variant/gzip
    /// header) computed from the same bytes; see [`probe`]. For a
    /// RAR set loaded complete from disk the split finding is
    /// cleared: the other volumes are already here.
    pub probe: ArchiveProbe,
    data: Vec<u8>,
    /// RAR volume set (split set from disk, or a single-volume
    /// set wrapping the bytes) when the format is RAR (`data`
    /// is then empty; reads go through the set's session, so
    /// forward solid reads decode each predecessor once).
    rar_set: Option<crabby_core::rar::RarVolumeSet>,
}

/// Manual Debug: the retained archive bytes are payload,
/// never log material (derived Debug printed all of them).
impl std::fmt::Debug for ArchiveDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveDoc")
            .field("path", &self.path)
            .field("display_name", &self.display_name)
            .field("format", &self.format)
            .field("entries", &self.entries.len())
            .field("archive_size", &self.archive_size)
            .field("volume_count", &self.volume_count)
            .field("data_len", &self.data.len())
            .field("rar_set", &self.rar_set.is_some())
            .finish_non_exhaustive()
    }
}

/// Open `path` only if it is a regular file, without ever
/// blocking on a FIFO/device swapped in after a metadata
/// check: O_NONBLOCK makes the open itself non-blocking,
/// then the handle's own metadata is judged. Reading a
/// regular file through a non-blocking handle is ordinary.
fn open_regular_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK: Linux 04000, macOS/BSD 0x0004.
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        opts.custom_flags(0x0004);
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        opts.custom_flags(0o4000);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Split-volume set beside `path` for the numeric (`.001`) and
/// spanned-ZIP (`.z01`..`.zip`) schemes, in volume order.
/// `Ok(None)` = not a split name, or a lone first volume with no
/// successor beside it (opened as a plain archive; the parser
/// then judges completeness). A missing first/middle volume is
/// `MissingVolume` naming the expected file. RAR sets are
/// sequenced by core and never reach here.
/// Discovered sibling volumes must be regular files, not
/// symlinks: a planted `x.zip.002 -> /elsewhere` must not
/// inject bytes from outside the set. The explicitly opened
/// path itself may be a symlink (the user's choice).
fn refuse_symlink_siblings(paths: &[PathBuf], opened: &Path) -> Result<()> {
    for vol in paths {
        if vol != opened && fs::symlink_metadata(vol).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(ArchiveError::UnsafePath(format!(
                "split volume {} is a symlink; refusing to follow it outside the set",
                vol.display()
            )));
        }
    }
    Ok(())
}

fn split_volume_paths(path: &Path) -> Result<Option<Vec<PathBuf>>> {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Ok(None);
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let lower = name.to_ascii_lowercase();
    // Numeric: name.<archive-ext>.NNN
    if let Some((stem, digits)) = lower.rsplit_once('.') {
        if digits.len() >= 3
            && digits.bytes().all(|b| b.is_ascii_digit())
            && probe::has_archive_ext(stem)
        {
            // Index too large for u32 is still a split volume
            // (probe reports it the same way); parsing it as
            // 0 used to open the fragment as a plain archive.
            let trimmed = digits.trim_start_matches('0');
            let index: Option<u32> = if trimmed.is_empty() {
                None
            } else {
                trimmed.parse().ok()
            };
            if !trimmed.is_empty() {
                let width = digits.len();
                let base = &name[..stem.len()];
                let vol = |i: u32| parent.join(format!("{base}.{i:0width$}"));
                if !vol(1).is_file() {
                    return Err(ArchiveError::MissingVolume(
                        vol(1).file_name().unwrap().to_string_lossy().into_owned(),
                    ));
                }
                let mut paths = Vec::new();
                let mut i = 1;
                while vol(i).is_file() {
                    paths.push(vol(i));
                    i += 1;
                    if i > 10_000 {
                        return Err(ArchiveError::LimitExceeded(
                            "more than 10000 split volumes".into(),
                        ));
                    }
                }
                // A farther volume proves a gap even when it
                // is not the immediate next-but-one: probing
                // only vol(n+2) opened a.001+a.004 as a plain
                // fragment. Scan siblings (bounded by the
                // directory listing itself) for any index
                // past the missing one.
                let farther = fs::read_dir(parent).is_ok_and(|items| {
                    items.flatten().any(|item| {
                        let fname = item.file_name().to_string_lossy().into_owned();
                        fname
                            .strip_prefix(base)
                            .and_then(|rest| rest.strip_prefix('.'))
                            .is_some_and(|digits| {
                                digits.len() >= 3
                                    && digits.bytes().all(|b| b.is_ascii_digit())
                                    && digits
                                        .parse::<u64>()
                                        .is_ok_and(|n| n > paths.len() as u64 + 1)
                            })
                    })
                });
                if paths.len() == 1 && index == Some(1) && !farther {
                    return Ok(None);
                }
                // A gap after the opened volume means the set on
                // disk is incomplete even though a later volume
                // was opened: consecutive scan already stopped at
                // the gap, so name it when the opened index lies
                // beyond the consecutive run, when the index is
                // unrepresentably large, or when a volume past
                // the gap proves the set was meant to continue.
                if index.is_none_or(|i| i as usize > paths.len()) || farther {
                    return Err(ArchiveError::MissingVolume(
                        vol(paths.len() as u32 + 1)
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    ));
                }
                refuse_symlink_siblings(&paths, path)?;
                return Ok(Some(paths));
            }
        }
    }
    // Spanned ZIP: name.z01, name.z02, ..., name.zip (last).
    let spanned = if lower.ends_with(".zip") {
        Some(name[..name.len() - 4].to_string())
    } else if lower.len() > 4 && lower.is_char_boundary(lower.len() - 4) {
        let (stem, ext) = lower.split_at(lower.len() - 4);
        if ext.starts_with(".z") && ext[2..].bytes().all(|b| b.is_ascii_digit()) && !stem.is_empty()
        {
            Some(name[..name.len() - 4].to_string())
        } else {
            None
        }
    } else {
        None
    };
    if let Some(base) = spanned {
        // Preserve the set's extension case: A.Z01/A.ZIP on
        // a case-sensitive filesystem is the same scheme,
        // and constructing lowercase siblings opened the
        // lone last volume as a fragment.
        let upper =
            name.ends_with(".ZIP") || (name.len() > 4 && name[name.len() - 4..].starts_with(".Z"));
        let zext = if upper { "Z" } else { "z" };
        let zipext = if upper { "ZIP" } else { "zip" };
        // Fall back to the other case for the first volume
        // when the opened name's case has no set beside it.
        let (zext, zipext) = if parent.join(format!("{base}.{zext}01")).is_file() {
            (zext, zipext)
        } else {
            let alt_z = if upper { "z" } else { "Z" };
            if parent.join(format!("{base}.{alt_z}01")).is_file() {
                (alt_z, if upper { "zip" } else { "ZIP" })
            } else {
                (zext, zipext)
            }
        };
        let vol = |i: u32| parent.join(format!("{base}.{zext}{i:02}"));
        let first = vol(1);
        if first.is_file() {
            let opened_index: Option<u32> = if lower.ends_with(".zip") {
                None
            } else {
                lower.rsplit(".z").next().and_then(|d| d.parse().ok())
            };
            let mut paths = Vec::new();
            let mut i = 1u32;
            loop {
                let v = vol(i);
                if v.is_file() {
                    paths.push(v);
                    i += 1;
                    if i > 10_000 {
                        return Err(ArchiveError::LimitExceeded(
                            "more than 10000 split volumes".into(),
                        ));
                    }
                } else {
                    break;
                }
            }
            // Any farther .zNN (either case) proves a gap,
            // not just the immediate next-but-one.
            let farther = fs::read_dir(parent).is_ok_and(|items| {
                items.flatten().any(|item| {
                    let fname = item.file_name().to_string_lossy().into_owned();
                    fname.strip_prefix(&base).is_some_and(|rest| {
                        let rest = rest.to_ascii_lowercase();
                        rest.strip_prefix(".z").is_some_and(|digits| {
                            !digits.is_empty()
                                && digits.bytes().all(|b| b.is_ascii_digit())
                                && digits
                                    .parse::<u64>()
                                    .is_ok_and(|n| n > paths.len() as u64 + 1)
                        })
                    })
                })
            });
            let gap = opened_index.is_some_and(|idx| idx as usize > paths.len()) || farther;
            if gap {
                let missing = vol(paths.len() as u32 + 1);
                return Err(ArchiveError::MissingVolume(
                    missing.file_name().unwrap().to_string_lossy().into_owned(),
                ));
            }
            let last = parent.join(format!("{base}.{zipext}"));
            if !last.is_file() {
                return Err(ArchiveError::MissingVolume(
                    last.file_name().unwrap().to_string_lossy().into_owned(),
                ));
            }
            paths.push(last);
            refuse_symlink_siblings(&paths, path)?;
            return Ok(Some(paths));
        }
        if lower.contains(".z") && !lower.ends_with(".zip") {
            return Err(ArchiveError::MissingVolume(
                first.file_name().unwrap().to_string_lossy().into_owned(),
            ));
        }
    }
    Ok(None)
}

/// Read and concatenate a split-volume set under the same
/// in-memory cap as a single archive.
fn read_split_volumes(paths: &[PathBuf]) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut data = Vec::new();
    let mut volume_lens: Vec<u64> = Vec::new();
    for vol in paths {
        let meta = fs::metadata(vol)?;
        if (data.len() as u64)
            .checked_add(meta.len())
            .is_none_or(|total| total > MAX_ARCHIVE_BYTES)
        {
            return Err(ArchiveError::LimitExceeded(format!(
                "split archive exceeds the {} in-memory limit",
                format_size(MAX_ARCHIVE_BYTES)
            )));
        }
        let before = data.len() as u64;
        let file = open_regular_file(vol)?;
        file.take(MAX_ARCHIVE_BYTES + 1 - before)
            .read_to_end(&mut data)?;
        // Each volume's contribution as actually read:
        // re-statting underflowed the prefix math when a
        // file grew between read and stat.
        volume_lens.push(data.len() as u64 - before);
    }
    if data.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(ArchiveError::LimitExceeded(format!(
            "split archive exceeds the {} in-memory limit",
            format_size(MAX_ARCHIVE_BYTES)
        )));
    }
    // A complete joined set is a single-disk archive:
    // normalize every disk field that still describes the
    // split layout, or core refuses the joined bytes as
    // multi-disk and every probe contradicts the join.
    // Spanned ZIP (Info-ZIP `-s`, PK\x07\x08 signature)
    // additionally stores the central-directory offset
    // relative to the disk the directory starts on; a
    // numeric split is the original archive cut in pieces,
    // so its offsets are already absolute.
    // Only a joined set that actually detects as ZIP gets
    // disk-field normalization: a split tar whose payload
    // ends in a crafted EOCD had payload bytes zeroed.
    let joined_is_zip = data.starts_with(b"PK\x07\x08")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x06\x06")
        || ArchiveKind::detect(&data) == Some(ArchiveKind::Core(ArchiveFormat::Zip));
    if paths.len() > 1 && data.len() >= 22 && joined_is_zip {
        let spanned_sig = data.starts_with(b"PK\x07\x08");
        let search_start = data.len().saturating_sub(22 + 65536);
        let eocd = (search_start..=data.len() - 22).rev().find(|&i| {
            &data[i..i + 4] == b"PK\x05\x06"
                && i + 22 + u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize == data.len()
        });
        if let Some(i) = eocd {
            let u16at = |d: &[u8], o: usize| u16::from_le_bytes([d[o], d[o + 1]]);
            // Disk fields claiming disks beyond this set are
            // not normalization fodder: a 2-volume set whose
            // directory claims disk 99 is missing 97 volumes,
            // however complete the joined bytes look.
            let max_disk = (paths.len() - 1) as u32;
            let classic_disk = u16at(&data, i + 4) as u32;
            let classic_cd_disk = u16at(&data, i + 6) as u32;
            if (classic_disk != 0xFFFF && classic_disk > max_disk)
                || (classic_cd_disk != 0xFFFF && classic_cd_disk > max_disk)
            {
                return Err(ArchiveError::Invalid(
                    "split set directory claims disks beyond the volumes present",
                ));
            }
            let u32at = |d: &[u8], o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
            let u64at = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
            // ZIP64 locator/record immediately before EOCD.
            let locator = (i >= 20 && &data[i - 20..i - 16] == b"PK\x06\x07").then(|| i - 20);
            let mut record = None;
            if let Some(loc) = locator {
                let declared = u64at(&data, loc + 8);
                let prefix_last: u64 = volume_lens[..volume_lens.len() - 1].iter().sum();
                let mut at = usize::try_from(declared).unwrap_or(usize::MAX);
                if data.get(at..at + 4) != Some(b"PK\x06\x06".as_slice()) {
                    // Record offset relative to its disk:
                    // absolutize against the last volume.
                    if let Some(abs) = declared
                        .checked_add(prefix_last)
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|&abs| data.get(abs..abs + 4) == Some(b"PK\x06\x06".as_slice()))
                    {
                        at = abs;
                        data[loc + 8..loc + 16].copy_from_slice(&(abs as u64).to_le_bytes());
                    } else if loc >= 56 && &data[loc - 56..loc - 52] == b"PK\x06\x06" {
                        at = loc - 56;
                        data[loc + 8..loc + 16].copy_from_slice(&(at as u64).to_le_bytes());
                    }
                }
                if data.get(at..at + 4) == Some(b"PK\x06\x06".as_slice())
                    && at.checked_add(56).is_some_and(|end| end <= data.len())
                {
                    record = Some(at);
                }
                let locator_disk = u32::from_le_bytes(data[loc + 4..loc + 8].try_into().unwrap());
                let locator_total =
                    u32::from_le_bytes(data[loc + 16..loc + 20].try_into().unwrap());
                if locator_disk > max_disk || locator_total > paths.len() as u32 {
                    return Err(ArchiveError::Invalid(
                        "split set ZIP64 locator claims disks beyond the volumes present",
                    ));
                }
                if let Some(rec) = record {
                    let rec_disk = u32::from_le_bytes(data[rec + 16..rec + 20].try_into().unwrap());
                    let rec_cd_disk =
                        u32::from_le_bytes(data[rec + 20..rec + 24].try_into().unwrap());
                    if rec_disk > max_disk || rec_cd_disk > max_disk {
                        return Err(ArchiveError::Invalid(
                            "split set ZIP64 record claims disks beyond the volumes present",
                        ));
                    }
                }
                data[loc + 4..loc + 8].copy_from_slice(&0u32.to_le_bytes());
                data[loc + 16..loc + 20].copy_from_slice(&1u32.to_le_bytes());
            }
            // Effective directory description.
            let classic_total = u16at(&data, i + 10);
            let classic_cd = u32at(&data, i + 16);
            let (mut total, mut cd_offset, cd_disk) = match record {
                Some(rec) => (
                    u64at(&data, rec + 32),
                    u64at(&data, rec + 48),
                    u32at(&data, rec + 20) as usize,
                ),
                None => (
                    classic_total as u64,
                    classic_cd as u64,
                    u16at(&data, i + 6) as usize,
                ),
            };
            if classic_total != 0xFFFF {
                total = classic_total as u64;
            }
            if classic_cd != 0xFFFF_FFFF {
                cd_offset = classic_cd as u64;
            }
            let prefix_cd: u64 = if spanned_sig {
                volume_lens
                    .iter()
                    .take(cd_disk.min(volume_lens.len().saturating_sub(1)))
                    .sum()
            } else {
                0
            };
            cd_offset = cd_offset.saturating_add(prefix_cd);
            // Classic EOCD to single-disk form.
            data[i + 4..i + 6].copy_from_slice(&0u16.to_le_bytes());
            data[i + 6..i + 8].copy_from_slice(&0u16.to_le_bytes());
            if classic_total != 0xFFFF {
                data[i + 8..i + 10].copy_from_slice(&classic_total.to_le_bytes());
            }
            if classic_cd != 0xFFFF_FFFF {
                let fixed = cd_offset.min(0xFFFF_FFFF) as u32;
                data[i + 16..i + 20].copy_from_slice(&fixed.to_le_bytes());
            }
            if let Some(rec) = record {
                let rec_total = u64at(&data, rec + 32);
                data[rec + 16..rec + 20].copy_from_slice(&0u32.to_le_bytes());
                data[rec + 20..rec + 24].copy_from_slice(&0u32.to_le_bytes());
                data[rec + 24..rec + 32].copy_from_slice(&rec_total.to_le_bytes());
                data[rec + 48..rec + 56].copy_from_slice(&cd_offset.to_le_bytes());
            }
            // Per-entry disk_start: a complete set has every
            // entry on the joined disk.
            if let Ok(mut pos) = usize::try_from(cd_offset) {
                for _ in 0..total.min(100_000) {
                    if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice())
                        || pos.checked_add(46).is_none_or(|end| end > data.len())
                    {
                        break;
                    }
                    let name_len = u16at(&data, pos + 28) as usize;
                    let extra_len = u16at(&data, pos + 30) as usize;
                    let comment_len = u16at(&data, pos + 32) as usize;
                    let disk_start = u16at(&data, pos + 34);
                    if disk_start == 0xFFFF {
                        // ZIP64 extra disk value: after the
                        // saturated size/offset values.
                        let mut off = pos + 46 + name_len;
                        let extra_end = off + extra_len;
                        while off + 4 <= extra_end && off + 4 <= data.len() {
                            let tag = u16at(&data, off);
                            let size = u16at(&data, off + 2) as usize;
                            if tag == 0x0001 {
                                let mut v = off + 4;
                                for field in [20usize, 24, 42] {
                                    if u32at(&data, pos + field) == 0xFFFF_FFFF {
                                        v += 8;
                                    }
                                }
                                // The ZIP64 disk value gets the
                                // same beyond-set check as the
                                // classic spelling, and the
                                // zero-write must land inside
                                // the extra field, not in the
                                // comment/next header.
                                if v + 4 > extra_end || v + 4 > data.len() {
                                    return Err(ArchiveError::Invalid(
                                        "split set entry ZIP64 extra is truncated before its disk field",
                                    ));
                                }
                                let zip64_disk = u32at(&data, v);
                                if zip64_disk > max_disk {
                                    return Err(ArchiveError::Invalid(
                                        "split set entry claims a disk beyond the volumes present",
                                    ));
                                }
                                data[v..v + 4].copy_from_slice(&0u32.to_le_bytes());
                                break;
                            }
                            off += 4 + size;
                        }
                    }
                    if disk_start != 0xFFFF && disk_start as u32 > max_disk {
                        return Err(ArchiveError::Invalid(
                            "split set entry claims a disk beyond the volumes present",
                        ));
                    }
                    data[pos + 34..pos + 36].copy_from_slice(&0u16.to_le_bytes());
                    let Some(next) = pos
                        .checked_add(46 + name_len + extra_len + comment_len)
                        .filter(|&next| next > pos && next <= data.len())
                    else {
                        break;
                    };
                    pos = next;
                }
            }
        }
    }
    Ok(data)
}

/// Listing filter query: space-separated tokens, all must match
/// (AND), case-insensitive.
/// - plain token: substring of the entry name (historical behavior)
/// - token with `*`/`?`: glob matched against the full name or
///   the file name (`*.txt`, `docs/*.md`)
/// - `ext:txt`: file-name extension (leading dot optional)
/// - `type:dir|file|link|special`
/// - `size:>1mb`, `size:<500kb`, `size:>=1024` (units b/kb/mb/gb,
///   1024-based; a bare number is bytes)
/// An unrecognized `key:` token is treated as plain substring
/// text, so filtering for a literal colon name still works.
pub fn entry_matches_query(entry: &EntryView, query: &str) -> bool {
    PreparedQuery::new(query).matches(entry)
}

/// A listing query tokenized once. `visible_entries` and the
/// agent list filter run the query over up to 100k entries;
/// lowercasing every token (and re-collecting every glob
/// pattern's chars) per entry made filtering quadratic in
/// allocation on attacker-chosen listings. Tokens, glob
/// patterns, and size thresholds are parsed here, once.
pub(crate) struct PreparedQuery {
    tokens: Vec<QueryToken>,
}

enum QueryToken {
    /// Over-cap query: matches nothing, by construction
    /// (a sentinel substring was matchable by a forged
    /// entry name carrying the sentinel text).
    Never,
    Substring(String),
    Glob(Vec<char>),
    Ext(String),
    Kind(&'static str),
    /// (operator, floor bytes, threshold has a fractional remainder)
    Size(&'static str, u64, bool),
}

/// Query/name fold shared by both sides of a match:
/// lowercase plus the destination-fold spellings a
/// filter must not hide (fullwidth letters/digits/dot/
/// colon, long s, final sigma, ff/fi/fl ligatures).
fn query_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // Invisible-format and Unicode-space characters do
        // not hide an entry from the filter that names its
        // plain spelling.
        if is_invisible_format(c)
            || matches!(
                c,
                '\u{00a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
            )
        {
            continue;
        }
        match c {
            '\u{00df}' => out.push_str("ss"),
            '\u{0149}' => out.push_str("\u{02bc}n"),
            '\u{0587}' => out.push_str("\u{0565}\u{0582}"),
            '\u{ff0e}' => out.push('.'),
            '\u{ff1a}' => out.push(':'),
            '\u{ff10}'..='\u{ff19}' => {
                out.push(char::from_u32(c as u32 - 0xff10 + '0' as u32).unwrap_or(c))
            }
            '\u{ff21}'..='\u{ff3a}' => {
                out.push(char::from_u32(c as u32 - 0xff21 + 'a' as u32).unwrap_or(c))
            }
            '\u{ff41}'..='\u{ff5a}' => {
                out.push(char::from_u32(c as u32 - 0xff41 + 'a' as u32).unwrap_or(c))
            }
            '\u{017f}' => out.push('s'),
            '\u{03c2}' => out.push('\u{03c3}'),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{00b5}' => out.push('\u{03bc}'),
            '\u{0131}' => out.push('i'),
            _ => {
                if crate::analysis::compatibility_fold_char(c, &mut out) {
                    // folded
                } else {
                    // Canonical decomposition, then the
                    // compatibility fold on each piece,
                    // matching the destination fold.
                    let mut decomposed = String::new();
                    crate::analysis::decompose_latin(c, &mut decomposed);
                    for d in decomposed.chars() {
                        if !crate::analysis::compatibility_fold_char(d, &mut out) {
                            out.extend(d.to_lowercase());
                        }
                    }
                }
            }
        }
    }
    // Canonical combining-mark order, like the
    // destination fold: cedilla-class marks sort before
    // below/above marks however the name spelled them.
    let mut chars: Vec<char> = out.chars().collect();
    let class = |c: char| match c {
        '\u{0321}' | '\u{0322}' | '\u{0327}' | '\u{0328}' => 202,
        '\u{0316}'..='\u{0333}' => 220,
        _ => 230,
    };
    let mut i = 0;
    while i < chars.len() {
        if ('\u{0300}'..='\u{036f}').contains(&chars[i]) {
            let start = i;
            while i < chars.len() && ('\u{0300}'..='\u{036f}').contains(&chars[i]) {
                i += 1;
            }
            chars[start..i].sort_by_key(|&c| class(c));
        } else {
            i += 1;
        }
    }
    chars.into_iter().collect()
}

impl PreparedQuery {
    pub(crate) fn new(query: &str) -> Self {
        // Bounded query: a flood filter string must not
        // materialize a token per word and run each over
        // the whole listing. Over-cap matches nothing
        // (the agent facade already caps at 4096 bytes).
        if query.len() > 4096 {
            return Self {
                tokens: vec![QueryToken::Never],
            };
        }
        let tokens = query
            .split_whitespace()
            .map(|raw| {
                let token = query_fold(raw);
                // A key token carrying invisible-format
                // characters is malformed literal text, not
                // a filter whose spelling was cleaned up.
                if raw.chars().any(is_invisible_format)
                    && (token.starts_with("ext:")
                        || token.starts_with("type:")
                        || token.starts_with("kind:")
                        || token.starts_with("size:"))
                {
                    return QueryToken::Substring(token);
                }
                if let Some(ext) = token.strip_prefix("ext:") {
                    // One documented optional leading dot;
                    // further dots are part of the (never
                    // matching) extension, not trimmed away.
                    let ext = ext.strip_prefix('.').unwrap_or(ext);
                    if ext.is_empty()
                        || ext.contains('.')
                        || ext.contains(['*', '?', '/', '\\', ':'])
                        || ext
                            .chars()
                            .any(|c| c.is_control() || is_invisible_format(c))
                    {
                        // `ext:` names no extension; treat it
                        // as literal text like other malformed
                        // key tokens, not a match-all filter.
                        return QueryToken::Substring(token);
                    }
                    return QueryToken::Ext(ext.to_string());
                }
                if let Some(kind) = token
                    .strip_prefix("type:")
                    .or_else(|| token.strip_prefix("kind:"))
                {
                    return match kind {
                        "dir" | "dirs" | "directory" | "directories" | "folder" | "folders" => {
                            QueryToken::Kind("dir")
                        }
                        "file" | "files" => QueryToken::Kind("file"),
                        "link" | "links" => QueryToken::Kind("link"),
                        "symlink" | "symlinks" | "symbolic" | "symbolic-link" | "softlink" => {
                            QueryToken::Kind("symlink")
                        }
                        "hardlink" | "hardlinks" | "hard-link" => QueryToken::Kind("hardlink"),
                        "special" | "specials" => QueryToken::Kind("special"),
                        "encrypted" => QueryToken::Kind("encrypted"),
                        "empty" => QueryToken::Kind("empty"),
                        _ => QueryToken::Substring(token),
                    };
                }
                if let Some(rest) = token.strip_prefix("size:") {
                    if let Some((op, threshold, remainder)) = parse_size_token(rest) {
                        return QueryToken::Size(op, threshold, remainder);
                    }
                    return QueryToken::Substring(token);
                }
                if token.contains('*') || token.contains('?') {
                    return QueryToken::Glob(token.chars().collect());
                }
                QueryToken::Substring(token)
            })
            .collect();
        Self { tokens }
    }

    pub(crate) fn matches(&self, entry: &EntryView) -> bool {
        if self.tokens.is_empty() {
            return true;
        }
        let name = query_fold(&entry.name);
        self.tokens.iter().all(|token| match token {
            QueryToken::Never => false,
            QueryToken::Substring(text) => name.contains(text.as_str()),
            QueryToken::Glob(pattern) => {
                glob_match(pattern, &name) || glob_match(pattern, &query_fold(entry.file_name()))
            }
            QueryToken::Ext(ext) => {
                // Judge the ADS stem (`a.txt:stream` is a
                // .txt destination) with Unicode-space/dot
                // edges trimmed; the stem before the
                // extension must be a real name, not a
                // hidden file. (Compound ext:tar.gz stays
                // literal text per proof16.)
                let folded = query_fold(entry.file_name());
                let stem_name = folded.split(':').next().unwrap_or(&folded);
                let stem_name = stem_name.trim_end_matches(|c: char| {
                    c == '.'
                        || c == ' '
                        || matches!(
                            c,
                            '\u{00a0}' | '\u{1680}' | '\u{2000}'
                                ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
                        )
                });
                !entry.is_dir
                    && !entry.is_refused_kind()
                    && stem_name
                        .strip_suffix(ext.as_str())
                        .and_then(|head| head.strip_suffix('.'))
                        .is_some_and(|stem| !stem.is_empty() && !stem.bytes().all(|b| b == b'.'))
            }
            QueryToken::Kind(kind) => match *kind {
                "dir" => entry.is_dir && !entry.is_refused_kind(),
                "file" => !entry.is_dir && !entry.is_refused_kind(),
                "link" => {
                    entry.special.is_none()
                        && (entry.is_link
                            || entry.link_kind.is_some()
                            || entry.link_target.is_some())
                }
                // Kind spellings judged whole: a forged
                // "not-a-symlink" kind is not a symlink.
                "symlink" => entry.link_kind.as_deref().is_some_and(|k| {
                    let k: String = k
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                        .to_ascii_lowercase();
                    matches!(k.as_str(), "symlink" | "symboliclink" | "softlink")
                }),
                "hardlink" => entry.link_kind.as_deref().is_some_and(|k| {
                    let k: String = k
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                        .to_ascii_lowercase();
                    k == "hardlink"
                }),
                "encrypted" => {
                    !entry.is_dir && !entry.is_refused_kind() && entry.encryption != Encryption::No
                }
                "empty" => !entry.is_dir && !entry.is_refused_kind() && entry.size == 0,
                _ => entry.special.is_some(),
            },
            QueryToken::Size(op, threshold, remainder) => {
                // A file filter like type:file/ext:: refused
                // kinds and folders declaring a size are not
                // matching files.
                if entry.is_dir || entry.is_refused_kind() {
                    return false;
                }
                match *op {
                    // Exact fractional thresholds: 1024.9216 is
                    // not 1024 for =, >=, or <.
                    ">" => entry.size > *threshold,
                    ">=" => entry.size > *threshold || (entry.size == *threshold && !remainder),
                    "<" => entry.size < *threshold || (entry.size == *threshold && *remainder),
                    "<=" => entry.size <= *threshold,
                    _ => entry.size == *threshold && !remainder,
                }
            }
        })
    }
}

/// Parse a `size:` token body into (operator, floor
/// threshold bytes, fractional-remainder flag). Integer
/// and decimal forms parse exactly as rationals: f64
/// rounding made `size:=9007199254740993` match the wrong
/// size, saturated a 2^64 decimal threshold to u64::MAX,
/// and truncated fractional bytes (`1.0009kb` -> 1024).
fn parse_size_token(rest: &str) -> Option<(&'static str, u64, bool)> {
    let (op, num) = if let Some(n) = rest.strip_prefix(">=") {
        (">=", n)
    } else if let Some(n) = rest.strip_prefix("<=") {
        ("<=", n)
    } else if let Some(n) = rest.strip_prefix('>') {
        (">", n)
    } else if let Some(n) = rest.strip_prefix('<') {
        ("<", n)
    } else if let Some(n) = rest.strip_prefix('=') {
        ("=", n)
    } else {
        // No operator is exact equality, like `=`.
        ("=", rest)
    };
    let (digits, mult) = if let Some(n) = num.strip_suffix("pib").or_else(|| num.strip_suffix("pb"))
    {
        (n, 1u64 << 50)
    } else if let Some(n) = num.strip_suffix("tib").or_else(|| num.strip_suffix("tb")) {
        (n, 1u64 << 40)
    } else if let Some(n) = num.strip_suffix("gib") {
        (n, 1u64 << 30)
    } else if let Some(n) = num.strip_suffix("mib") {
        (n, 1u64 << 20)
    } else if let Some(n) = num.strip_suffix("kib") {
        (n, 1u64 << 10)
    } else if let Some(n) = num.strip_suffix("gb") {
        (n, 1u64 << 30)
    } else if let Some(n) = num.strip_suffix("mb") {
        (n, 1u64 << 20)
    } else if let Some(n) = num.strip_suffix("kb") {
        (n, 1u64 << 10)
    } else if let Some(n) = num.strip_suffix("eib").or_else(|| num.strip_suffix("eb")) {
        (n, 1u64 << 60)
    } else if let Some(n) = num.strip_suffix('b') {
        (n, 1)
    } else if let Some(n) = num.strip_suffix('k') {
        (n, 1u64 << 10)
    } else if let Some(n) = num.strip_suffix('m') {
        (n, 1u64 << 20)
    } else if let Some(n) = num.strip_suffix('g') {
        (n, 1u64 << 30)
    } else if let Some(n) = num.strip_suffix('t') {
        (n, 1u64 << 40)
    } else if let Some(n) = num.strip_suffix('p') {
        (n, 1u64 << 50)
    } else if let Some(n) = num.strip_suffix('e') {
        (n, 1u64 << 60)
    } else {
        (num, 1)
    };
    // Exact grammar: digits, optionally one fractional
    // part when a unit is present (`1.5mb`). No sign, no
    // exponent, no fractional bytes — f64 parsing repaired
    // all three into a different threshold.
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || digits.matches('.').count() > 1
        || digits.starts_with('.')
        || digits.ends_with('.')
        || (digits.contains('.') && mult == 1)
    {
        return None;
    }
    if !digits.contains('.') {
        let value: u64 = digits.parse().ok()?;
        // Over-range thresholds are malformed tokens, not
        // a saturated u64::MAX equality.
        return value.checked_mul(mult).map(|v| (op, v, false));
    }
    let (int_part, frac_part) = digits.split_once('.')?;
    let int_value: u128 = int_part.parse().ok()?;
    // Keep 18 fractional digits exactly; a non-zero tail
    // past them is remainder, never dropped.
    let (frac_kept, tail_nonzero) = if frac_part.len() > 18 {
        (&frac_part[..18], frac_part[18..].bytes().any(|b| b != b'0'))
    } else {
        (frac_part, false)
    };
    let frac_value: u128 = frac_kept.parse().ok()?;
    let denom: u128 = 10u128.checked_pow(frac_kept.len() as u32)?;
    let numer = frac_value.checked_mul(mult as u128)?;
    let total = int_value
        .checked_mul(mult as u128)?
        .checked_add(numer / denom)?;
    let remainder = numer % denom != 0 || tail_nonzero;
    if total > u64::MAX as u128 || (total == u64::MAX as u128 && remainder) {
        return None;
    }
    Some((op, total as u64, remainder))
}

/// Iterative glob match (`*` any run, `?` one char), no
/// recursion, bounded by pattern x text in the worst case.
/// The pattern arrives pre-collected (see [`PreparedQuery`]).
fn glob_match(pattern: &[char], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = pi;
            retry = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Decoded-payload cache for one multi-entry operation
/// (integrity test, extraction, conversion). DEB/RPM/LZ4
/// entry reads decode the whole payload stream and re-list
/// it; CAB reads re-list the cabinet. Doing that per entry
/// made those operations quadratic in entry count — a
/// many-entry package could hang the integrity test on
/// repeated decompression of the same bytes. One cache per
/// operation decodes/lists once and slices every entry
/// from it; a single-entry read uses a fresh cache, so
/// listing-only docs never retain a decoded payload.
#[derive(Default)]
pub(crate) struct PayloadCache {
    zip_entries: Option<std::sync::Arc<Vec<crabby_core::archive::ZipEntry>>>,
    inner: Option<std::sync::Arc<Vec<u8>>>,
    tar_entries: Option<std::sync::Arc<Vec<crabby_core::tar::TarEntry>>>,
    container_entries: Option<std::sync::Arc<Vec<crabby_core::containers::ContainerEntry>>>,
    cab_entries: Option<std::sync::Arc<Vec<crabby_core::cab::CabEntry>>>,
}

#[cfg(test)]
thread_local! {
    static PAYLOAD_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test hook: payload decodes/listings performed through
/// [`PayloadCache`] on this thread since the last reset.
#[cfg(test)]
pub(crate) fn payload_decode_count(reset: bool) -> usize {
    PAYLOAD_DECODES.with(|count| {
        let value = count.get();
        if reset {
            count.set(0);
        }
        value
    })
}

#[cfg(test)]
fn note_payload_decode() {
    PAYLOAD_DECODES.with(|count| count.set(count.get() + 1));
}

/// Removes destination directories this extraction
/// created when it refuses/fails, so a refused extraction
/// leaves no destination tree behind. Only empty
/// directories are removed (`remove_dir`), deepest first,
/// so anything a concurrent writer placed there survives.
struct DestCleanupGuard {
    missing: Vec<PathBuf>,
    armed: bool,
}

impl Drop for DestCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            for dir in &self.missing {
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

/// Count central-directory entries carrying a comment
/// (bounded walk; 0 when the directory cannot be walked).
fn zip_entry_comment_count(data: &[u8], selected: &[usize]) -> usize {
    let Some(probe) = probe::probe_zip(data) else {
        return 0;
    };
    if probe.multi_disk || probe.entries_total > MAX_LISTED_ENTRIES as u64 {
        return 0;
    }
    let Ok(mut pos) = usize::try_from(probe.central_dir_offset) else {
        return 0;
    };
    let mut count = 0usize;
    for index in 0..probe.entries_total {
        if data.get(pos..pos + 4) != Some(b"PK\x01\x02".as_slice()) {
            return 0;
        }
        let u16at = |o: usize| -> Option<usize> {
            data.get(pos + o..pos + o + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
        };
        let (Some(name), Some(extra), Some(comment)) = (u16at(28), u16at(30), u16at(32)) else {
            return 0;
        };
        if comment > 0 && selected.contains(&(index as usize)) {
            count += 1;
        }
        pos += 46 + name + extra + comment;
    }
    count
}

/// A forged ZIP EOCD inside another format's payload must
/// not lend the doc ZIP verdicts: when the detected format
/// is not ZIP, the ZIP probe and its warnings are dropped
/// (the standalone `probe_archive` still reports the raw
/// structural facts; a listed tar is not a multi-disk zip).
fn gate_zip_probe(format: ArchiveKind, probe: &mut ArchiveProbe) {
    if format == ArchiveKind::Core(ArchiveFormat::Zip) {
        return;
    }
    if probe.zip.take().is_some() {
        probe.warnings.retain(|w| {
            !w.starts_with("ZIP64 directory")
                && !w.starts_with("multi-disk ZIP")
                && !w.starts_with("strong encryption flag")
                && !w.starts_with("classic directory record disagrees")
                && !w.starts_with("encryption state unknown: central directory")
                && !w.contains("password-protected entr")
        });
    }
}

impl ArchiveDoc {
    pub fn open_path(path: &Path) -> Result<Self> {
        Self::open_path_with_password(path, None)
    }

    /// [`ArchiveDoc::open_path`] with an optional password, for
    /// header-encrypted 7z/RAR5/RAR4 archives that cannot list
    /// without one.
    pub fn open_path_with_password(path: &Path, password: Option<&[u8]>) -> Result<Self> {
        // Split ZIP/7z volume sets (.001 numeric, spanned .z01):
        // join the whole set beside the opened volume, then open
        // the concatenated bytes as one archive.
        if let Some(paths) = split_volume_paths(path)? {
            let data = read_split_volumes(&paths)?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let mut doc = Self::open_bytes_with_password(name, data, password)?;
            doc.path = Some(path.to_path_buf());
            doc.volume_count = paths.len();
            doc.probe.split = None;
            doc.probe.warnings.retain(|w| {
                !w.contains("split") && !w.contains("volume") && !w.contains("multi-disk")
            });
            if let Some(zip) = &mut doc.probe.zip {
                zip.multi_disk = false;
            }
            return Ok(doc);
        }
        // Bounded read (metadata first, then a `take` cap so a
        // growing file or device node cannot exhaust memory).
        use std::io::Read as _;
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            // FIFO/device/socket: opening would block or
            // stream unboundedly before any format check.
            return Err(ArchiveError::Invalid("archive path is not a regular file"));
        }
        if meta.len() > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "archive is {} - larger than the {} in-memory limit",
                format_size(meta.len()),
                format_size(MAX_ARCHIVE_BYTES)
            )));
        }
        let file = open_regular_file(path)?;
        let mut data = Vec::new();
        file.take(MAX_ARCHIVE_BYTES + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "archive exceeds the {} in-memory limit",
                format_size(MAX_ARCHIVE_BYTES)
            )));
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        // RAR: sequence the volume set beside the opened file
        // (.partN.rar / legacy .rar+.rNN, opening any volume).
        // A needed volume that is not present errors here naming
        // the expected file, instead of listing fragments that
        // can never be read.
        if detect_format(&data) == Some(ArchiveFormat::Rar) {
            let set = crabby_core::rar::load_rar_volume_set_with_limit_and_password(
                path,
                MAX_ARCHIVE_BYTES,
                password,
            )?;
            let entries = rar_entry_views(set.entries(), true);
            if entries.len() > MAX_LISTED_ENTRIES {
                return Err(ArchiveError::LimitExceeded(format!(
                    "more than {MAX_LISTED_ENTRIES} entries; refusing possible decompression bomb"
                )));
            }
            let mut probe = probe_archive(&name, &data);
            probe.split = None;
            probe.warnings.retain(|w| {
                !w.contains("split") && !w.contains("volume") && !w.contains("multi-disk")
            });
            gate_zip_probe(ArchiveKind::Core(ArchiveFormat::Rar), &mut probe);
            let volume_count = set.volume_count();
            let archive_size = set.total_bytes();
            let (data, rar_set) = (Vec::new(), Some(set));
            return Ok(Self {
                path: Some(path.to_path_buf()),
                display_name: name,
                format: ArchiveKind::Core(ArchiveFormat::Rar),
                entries,
                archive_size,
                volume_count,
                probe,
                data,
                rar_set,
            });
        }
        let mut doc = Self::open_bytes_with_password(name, data, password)?;
        doc.path = Some(path.to_path_buf());
        Ok(doc)
    }

    pub fn open_bytes(display_name: String, data: Vec<u8>) -> Result<Self> {
        Self::open_bytes_with_password(display_name, data, None)
    }

    /// [`ArchiveDoc::open_bytes`] with an optional password
    /// (UTF-8 bytes). Only header-encrypted 7z/RAR5/RAR4 need it
    /// at open time; it is used to list and then dropped, never
    /// stored.
    pub fn open_bytes_with_password(
        display_name: String,
        data: Vec<u8>,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        if data.len() as u64 > MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "archive exceeds the {} in-memory limit",
                format_size(MAX_ARCHIVE_BYTES)
            )));
        }
        let format = ArchiveKind::detect(&data)
            .ok_or(ArchiveError::Unsupported("unrecognized archive format"))?;
        if format == ArchiveKind::Core(ArchiveFormat::Rar) {
            // Keep the bytes in a single-volume set so reads
            // share its solid-chain session instead of
            // rebuilding the chain (and re-listing) per entry.
            let set = crabby_core::rar::RarVolumeSet::from_single_volume(
                display_name.clone(),
                data,
                password,
            )?;
            let entries = rar_entry_views(set.entries(), true);
            if entries.len() > MAX_LISTED_ENTRIES {
                return Err(ArchiveError::LimitExceeded(format!(
                    "more than {MAX_LISTED_ENTRIES} entries; refusing possible decompression bomb"
                )));
            }
            let mut probe = probe_archive(&display_name, set.first_volume_bytes());
            gate_zip_probe(format, &mut probe);
            return Ok(Self {
                path: None,
                display_name,
                format,
                entries,
                archive_size: set.total_bytes(),
                volume_count: 1,
                probe,
                data: Vec::new(),
                rar_set: Some(set),
            });
        }
        // Same forged-count guard as the strict audit: a
        // ZIP64 directory declaring an astronomical entry
        // count must be refused before the listing builder
        // allocates for it.
        if format == ArchiveKind::Core(ArchiveFormat::Zip) {
            if let Some(probe) = probe::probe_zip(&data) {
                if probe.entries_total > MAX_LISTED_ENTRIES as u64 {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "more than {MAX_LISTED_ENTRIES} entries; refusing possible decompression bomb"
                    )));
                }
            }
        }
        let entries = build_entries(format, &display_name, &data, password)?;
        if entries.len() > MAX_LISTED_ENTRIES {
            return Err(ArchiveError::LimitExceeded(format!(
                "more than {MAX_LISTED_ENTRIES} entries; refusing possible decompression bomb"
            )));
        }
        let mut probe = probe_archive(&display_name, &data);
        gate_zip_probe(format, &mut probe);
        // Shape facts the probe's signature-level walk does
        // not establish for the package/container formats:
        // cabinet set membership, trailing/aliased/hidden
        // cabinet bytes, skippable/concatenated LZ4 frames.
        // Named in the probe so no surface presents such a
        // file as a plain complete archive.
        for warning in shape_warnings(format, &data) {
            if !probe.warnings.contains(&warning) {
                probe.warnings.push(warning);
            }
        }
        if probe.warnings.len() > 64 {
            let more = probe.warnings.len() - 64;
            probe.warnings.truncate(64);
            probe
                .warnings
                .push(format!("... and {more} more warning(s) (truncated)"));
        }
        // Probe warnings embed archive-controlled names
        // (maintainer scripts, signatures): one warning is
        // one line, whatever the package claims.
        probe.warnings = probe
            .warnings
            .iter()
            .map(|w| sanitize_metadata_line(w))
            .collect();
        Ok(Self {
            path: None,
            display_name,
            format,
            entries,
            archive_size: data.len() as u64,
            volume_count: 1,
            probe,
            data,
            rar_set: None,
        })
    }

    /// Archive byte size derived from retained bytes / RAR
    /// set, never the public `archive_size` field: a forged
    /// huge field must not launder ratio budgets.
    pub(crate) fn effective_archive_size(&self) -> u64 {
        match &self.rar_set {
            Some(set) => set.total_bytes(),
            None => self.data.len() as u64,
        }
    }

    pub fn total_unpacked(&self) -> u64 {
        // Saturating: declared sizes are attacker-controlled and
        // their sum must never panic/wrap in a listing summary.
        self.entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
            .fold(0u64, |acc, e| acc.saturating_add(e.size))
    }
    /// Bytes retained for entry reads (empty for RAR volume
    /// sets, whose reads go through the set session).
    pub(crate) fn retained_bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn file_count(&self) -> usize {
        // Regular files, as listing_summary counts: link
        // and special entries are not files.
        self.entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
            .count()
    }
    pub fn encrypted_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.encryption.is_encrypted())
            .count()
    }
    pub fn has_encrypted(&self) -> bool {
        self.encrypted_count() > 0
    }
    /// Entries whose encryption state could not be
    /// determined; convert/edit refuse them like encrypted
    /// ones, so catalogs must not call them allowed.
    pub fn has_unknown_encryption(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e.encryption, Encryption::Unknown(_)))
    }

    /// Whether any encrypted entry can actually be decrypted
    /// with a password (ZipCrypto / WinZip AES ZIP, AES-256
    /// 7z, RAR5 AES-256 / RAR4 AES-128). The GUI prompts
    /// only when this is true, so archives whose only
    /// encryption is undecryptable (e.g. ZIP strong) never
    /// ask for a password that cannot help.
    /// Every ZIP entry's encryption kind in one central-
    /// directory pass. The per-entry `zip_entry_encryption`
    /// re-parses the whole directory, so classifying a
    /// many-entry encrypted listing entry-by-entry was
    /// quadratic on attacker-chosen listings.
    pub(crate) fn zip_encryptions(&self) -> Option<Vec<ZipEncryption>> {
        if self.format != ArchiveKind::Core(ArchiveFormat::Zip) {
            return None;
        }
        crabby_core::zipcrypto::zip_entry_encryptions(&self.data).ok()
    }

    pub fn has_decryptable_encrypted(&self) -> bool {
        let zip_kinds = self.zip_encryptions();
        self.entries.iter().enumerate().any(|(pos, e)| {
            !e.is_dir
                && e.encryption.is_encrypted()
                && match self.format {
                    ArchiveKind::Core(ArchiveFormat::SevenZip | ArchiveFormat::Rar) => {
                        e.decryptable
                    }
                    ArchiveKind::Core(ArchiveFormat::Zip) => zip_kinds
                        .as_ref()
                        .and_then(|kinds| kinds.get(pos))
                        .is_some_and(|kind| {
                            matches!(kind, ZipEncryption::Traditional | ZipEncryption::WinZipAes)
                        }),
                    _ => false,
                }
        })
    }

    /// One-line listing summary for the status bar, e.g.
    /// `7z: 12 files, 3.1 MB unpacked, methods LZMA2 (10), Copy (2), 4 solid`.
    pub fn listing_summary(&self) -> String {
        // Method strings are attacker-chosen (Method NNNN):
        // count in a map, not a linear scan per entry.
        let mut method_counts: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for e in self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
        {
            *method_counts.entry(e.method.as_str()).or_default() += 1;
        }
        let mut methods: Vec<(String, usize)> = method_counts
            .into_iter()
            .map(|(m, n)| (m.to_string(), n))
            .collect();
        methods.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        // Distinct method strings are attacker-chosen: cap
        // the list (tail counted) and keep the summary one
        // line, however many methods the listing invents.
        let shown = methods.len().min(8);
        let mut method_text = methods[..shown]
            .iter()
            .map(|(m, n)| {
                // Method strings are archive-controlled:
                // a 5000-char method must not flood the
                // one-line summary eight times over.
                let label = sanitize_metadata_line(m);
                // A blank method label is no method at all;
                // quoting " (1)" invents a method fact.
                let label = if label.trim().is_empty() {
                    "unknown method".to_string()
                } else {
                    label
                };
                let label: String = if label.chars().count() > 64 {
                    label.chars().take(64).collect::<String>() + "…"
                } else {
                    label
                };
                format!("{label} ({n})")
            })
            .collect::<Vec<_>>()
            .join(", ");
        if methods.len() > shown {
            method_text.push_str(&format!(", +{} more methods", methods.len() - shown));
        }
        let files = self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
            .count();
        // Unpacked bytes describe the same counted files:
        // link/special declared sizes are not file bytes.
        let file_bytes = self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind())
            .fold(0u64, |acc, e| acc.saturating_add(e.size));
        let folders = self
            .entries
            .iter()
            .filter(|e| e.is_dir && !e.is_refused_kind())
            .count();
        let mut out = format!(
            "{}: {} files, {} unpacked",
            self.format.label(),
            files,
            format_size(file_bytes)
        );
        if folders > 0 {
            out.push_str(&format!(
                ", {folders} folder{}",
                if folders == 1 { "" } else { "s" }
            ));
        }
        let links = self
            .entries
            .iter()
            .filter(|e| e.is_link || e.link_kind.is_some() || e.link_target.is_some())
            .count();
        if links > 0 {
            out.push_str(&format!(", {links} link(s)"));
        }
        let specials = self
            .entries
            .iter()
            .filter(|e| {
                e.special.is_some()
                    && !e.is_link
                    && e.link_kind.is_none()
                    && e.link_target.is_none()
            })
            .count();
        if specials > 0 {
            out.push_str(&format!(", {specials} special"));
        }
        let payload_dirs = self
            .entries
            .iter()
            .filter(|e| e.is_dir && e.dir_carries_payload())
            .count();
        if payload_dirs > 0 {
            out.push_str(&format!(", {payload_dirs} folder(s) carrying data"));
        }
        if !method_text.is_empty() {
            out.push_str(&format!(", methods {method_text}"));
        }
        let solid = self
            .entries
            .iter()
            .filter(|e| e.solid && !e.is_dir && !e.is_refused_kind())
            .count();
        if solid > 0 {
            out.push_str(&format!(", {solid} solid"));
        }
        let split = self
            .entries
            .iter()
            .filter(|e| e.split && !e.is_dir && !e.is_refused_kind())
            .count();
        if split > 0 {
            out.push_str(&format!(", {split} split across volumes"));
        }
        if self.volume_count > 1 {
            // Quote a volume count only beside split
            // evidence; a forged count alone is an
            // inconsistency, not a fact.
            if self.probe.split.is_some() || split > 0 {
                out.push_str(&format!(", {} volumes", self.volume_count));
            } else {
                out.push_str(", inconsistent volume count");
            }
        }
        let encrypted_files = self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_refused_kind() && e.encryption.is_encrypted())
            .count();
        if encrypted_files > 0 {
            out.push_str(&format!(", {encrypted_files} password-protected"));
        }
        let unknown = self
            .entries
            .iter()
            .filter(|e| {
                !e.is_dir && !e.is_refused_kind() && matches!(e.encryption, Encryption::Unknown(_))
            })
            .count();
        if unknown > 0 {
            out.push_str(&format!(", {unknown} unknown encryption"));
        }
        let notable = self.probe.notable_summary();
        if !notable.is_empty() {
            out.push_str(&format!(" [{notable}]"));
        }
        out
    }

    /// Package/container metadata lines for the inspect
    /// dialog and agent facade: DEB/RPM identity, payload
    /// compression, maintainer scripts (listed, never
    /// executed), and signature honesty (present-but-unverified
    /// is stated, never implied verified); CAB folder
    /// compression and list-only entries. Empty for formats
    /// with no package metadata. Metadata that fails to parse
    /// is reported as such, not omitted.
    pub fn package_lines(&self) -> Vec<String> {
        let lines = match self.format {
            ArchiveKind::Deb => match crabby_core::deb::deb_info(&self.data) {
                Ok(info) => {
                    let mut lines = vec![
                        format!(
                            "Package: {} {} ({})",
                            info.package, info.version, info.architecture
                        ),
                        format!(
                            "Payload: data.tar ({}), control.tar ({})",
                            info.data_compression, info.control_compression
                        ),
                    ];
                    if let Some(desc) = &info.description {
                        lines.push(format!("Description: {desc}"));
                    }
                    if !info.maintainer_scripts.is_empty() {
                        lines.push(format!(
                            "Maintainer scripts (listed only, never executed): {}",
                            info.maintainer_scripts.join(", ")
                        ));
                    }
                    if info.has_md5sums {
                        lines.push(
                            "md5sums present (corruption check only, not a signature)".into(),
                        );
                    }
                    if !info.unverified_signatures.is_empty() {
                        lines.push(format!(
                            "Signatures present but NOT verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ));
                    }
                    if !info.unknown_members.is_empty() {
                        lines.push(format!(
                            "Unknown package members (not interpreted): {}",
                            info.unknown_members.join(", ")
                        ));
                    }
                    lines
                }
                Err(e) => vec![format!("Package metadata unreadable: {e}")],
            },
            ArchiveKind::Rpm => match crabby_core::rpm::rpm_info(&self.data) {
                Ok(info) => {
                    let mut lines = vec![
                        format!("Package: {}", info.nevra()),
                        format!(
                            "Payload: {} ({})",
                            info.payload_format.as_deref().unwrap_or("cpio"),
                            info.payload_compressor.as_deref().unwrap_or("gzip")
                        ),
                    ];
                    if let Some(summary) = &info.summary {
                        lines.push(format!("Summary: {summary}"));
                    }
                    if !info.verified_digests.is_empty() {
                        lines.push(format!(
                            "Header digests verified: {}",
                            info.verified_digests.join(", ")
                        ));
                    }
                    if !info.unverified_signatures.is_empty() {
                        lines.push(format!(
                            "Signatures present but NOT verified (no keyring): {}",
                            info.unverified_signatures.join(", ")
                        ));
                    }
                    lines
                }
                Err(e) => vec![format!("Package metadata unreadable: {e}")],
            },
            ArchiveKind::Cab => match crabby_core::cab::list_cab(&self.data) {
                Ok(listed) => {
                    let mut kinds: Vec<&str> = Vec::new();
                    for e in &listed {
                        let label = e.compression.label();
                        if !kinds.contains(&label) {
                            kinds.push(label);
                        }
                    }
                    let list_only = listed
                        .iter()
                        .filter(|e| e.unsupported_reason().is_some())
                        .count();
                    let mut lines = vec![format!(
                        "Cabinet folders: {}",
                        if kinds.is_empty() {
                            "none".to_string()
                        } else {
                            kinds.join(", ")
                        }
                    )];
                    if list_only > 0 {
                        lines.push(format!(
                            "{list_only} entr{} list only (Quantum/LZX or continued across cabinets)",
                            if list_only == 1 { "y" } else { "ies" }
                        ));
                    }
                    lines.extend(cab_shape_warnings(&self.data));
                    lines
                }
                Err(e) => vec![format!("Cabinet metadata unreadable: {e}")],
            },
            // Wrapper streams have no package identity, but
            // their stream shape (skippable/concatenated
            // frames/members, trailing bytes) is metadata a
            // reader must not silently swallow.
            ArchiveKind::Lz4
            | ArchiveKind::Core(ArchiveFormat::Gzip)
            | ArchiveKind::Core(ArchiveFormat::Xz)
            | ArchiveKind::Core(ArchiveFormat::Bzip2)
            | ArchiveKind::Core(ArchiveFormat::Zstd) => shape_warnings(self.format, &self.data),
            _ => Vec::new(),
        };
        // Every field above is archive-controlled: one
        // returned line is one line, with no forged extra
        // lines or terminal escapes (see
        // `sanitize_metadata_line`).
        lines
            .iter()
            .map(|line| sanitize_metadata_line(line))
            .collect()
    }

    /// Filter by `query` (see [`entry_matches_query`] for the
    /// token syntax) and sort. Plain text keeps the historical
    /// case-insensitive substring behavior.
    pub fn visible_entries(&self, query: &str, sort: SortKey) -> Vec<EntryView> {
        let prepared = PreparedQuery::new(query);
        // Index is position in the doc, re-stamped here:
        // the public field may be forged/stale, and callers
        // feed it back into read/extract by position.
        let mut out: Vec<EntryView> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| prepared.matches(e))
            .map(|(pos, e)| {
                let mut e = e.clone();
                e.index = pos;
                e
            })
            .collect();
        match sort {
            SortKey::ArchiveOrder => {}
            SortKey::Name => out.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase())),
            SortKey::SizeDesc => out.sort_by_key(|e| std::cmp::Reverse(e.size)),
            SortKey::SizeAsc => out.sort_by_key(|e| e.size),
            // Newest first; entries without a timestamp last,
            // ties broken by name for a stable table.
            SortKey::ModifiedDesc => out.sort_by_cached_key(|e| {
                (std::cmp::Reverse(e.modified_unix), e.name.to_lowercase())
            }),
        }
        out
    }

    pub fn read_entry(&self, index: usize) -> Result<Vec<u8>> {
        self.read_entry_with_password(index, None)
    }

    /// The decoded payload stream for DEB (data tar), RPM
    /// (cpio), or LZ4 (inner stream), through `cache`.
    fn cached_inner(&self, cache: &mut PayloadCache) -> Result<std::sync::Arc<Vec<u8>>> {
        if let Some(inner) = &cache.inner {
            return Ok(inner.clone());
        }
        #[cfg(test)]
        note_payload_decode();
        refuse_declared_bomb(self.format, &self.data)?;
        let inner = match self.format {
            ArchiveKind::Deb => crabby_core::deb::deb_payload(&self.data)?,
            ArchiveKind::Rpm => crabby_core::rpm::rpm_payload(&self.data)?,
            ArchiveKind::Lz4 => crabby_core::lz4::decode_lz4_capped(
                &self.data,
                wrapper_decode_cap(self.data.len() as u64),
            )?,
            ArchiveKind::Core(ArchiveFormat::Gzip) => crabby_core::tar::gunzip_capped(
                &self.data,
                wrapper_decode_cap(self.data.len() as u64),
            )?,
            ArchiveKind::Core(ArchiveFormat::Xz) => crabby_core::xz::decode_xz(&self.data)?,
            ArchiveKind::Core(ArchiveFormat::Bzip2) => {
                crabby_core::bzip2::decode_bzip2(&self.data)?
            }
            ArchiveKind::Core(ArchiveFormat::Zstd) => crabby_core::zstd::decode_zstd(&self.data)?,
            _ => return Err(ArchiveError::Unsupported("archive format")),
        };
        let inner = std::sync::Arc::new(inner);
        cache.inner = Some(inner.clone());
        Ok(inner)
    }

    fn cached_tar_entries(
        &self,
        cache: &mut PayloadCache,
        inner: &[u8],
    ) -> Result<std::sync::Arc<Vec<crabby_core::tar::TarEntry>>> {
        if let Some(entries) = &cache.tar_entries {
            return Ok(entries.clone());
        }
        #[cfg(test)]
        if self.format == ArchiveKind::Core(ArchiveFormat::Tar) {
            note_payload_decode();
        }
        let entries = std::sync::Arc::new(crabby_core::tar::list_tar(inner)?);
        cache.tar_entries = Some(entries.clone());
        Ok(entries)
    }

    fn cached_container_entries(
        &self,
        cache: &mut PayloadCache,
        inner: &[u8],
    ) -> Result<std::sync::Arc<Vec<crabby_core::containers::ContainerEntry>>> {
        if let Some(entries) = &cache.container_entries {
            return Ok(entries.clone());
        }
        #[cfg(test)]
        note_payload_decode();
        let entries = std::sync::Arc::new(match self.format {
            ArchiveKind::Rpm => crabby_core::containers::list_cpio(inner)?,
            ArchiveKind::Core(format) => crabby_core::archive::list_container(format, inner)?,
            _ => return Err(ArchiveError::Unsupported("archive format")),
        });
        cache.container_entries = Some(entries.clone());
        Ok(entries)
    }

    fn cached_cab_entries(
        &self,
        cache: &mut PayloadCache,
    ) -> Result<std::sync::Arc<Vec<crabby_core::cab::CabEntry>>> {
        if let Some(entries) = &cache.cab_entries {
            return Ok(entries.clone());
        }
        #[cfg(test)]
        note_payload_decode();
        let entries = std::sync::Arc::new(crabby_core::cab::list_cab(&self.data)?);
        cache.cab_entries = Some(entries.clone());
        Ok(entries)
    }

    fn cached_zip_entries(
        &self,
        cache: &mut PayloadCache,
    ) -> Result<std::sync::Arc<Vec<crabby_core::archive::ZipEntry>>> {
        if let Some(entries) = &cache.zip_entries {
            return Ok(entries.clone());
        }
        #[cfg(test)]
        note_payload_decode();
        let entries = std::sync::Arc::new(list_zip(&self.data)?);
        cache.zip_entries = Some(entries.clone());
        Ok(entries)
    }

    /// [`ArchiveDoc::read_entry`] with an optional password
    /// (raw bytes; for a typed password, its UTF-8 encoding —
    /// 7z passwords are Unicode and are hashed as UTF-16LE, so
    /// non-UTF-8 bytes are refused for 7z; RAR5 passwords are
    /// the raw UTF-8 bytes). Traditional-ZipCrypto, WinZip
    /// AES, 7z AES-256, and RAR5 AES-256 / RAR4 AES-128 entries
    /// (stored, or compressed — solid included — via
    /// decrypt-then-unpack) decrypt with the correct password
    /// and fail honestly with a wrong one; ZIP
    /// strong-encryption entries are refused with the
    /// specific reason whether or not a password is supplied.
    /// Unencrypted entries ignore the
    /// password, so one password can be offered for a mixed
    /// archive.
    pub fn read_entry_with_password(
        &self,
        index: usize,
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.read_entry_cached(index, password, &mut PayloadCache::default())
    }

    /// [`ArchiveDoc::read_entry_with_password`] through a
    /// caller-held [`PayloadCache`], for multi-entry
    /// operations that must not re-decode the payload per
    /// entry.
    pub(crate) fn read_entry_cached(
        &self,
        index: usize,
        password: Option<&[u8]>,
        cache: &mut PayloadCache,
    ) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get(index)
            .ok_or(ArchiveError::Invalid("archive entry index"))?;
        if entry.is_link || entry.link_kind.is_some() || entry.link_target.is_some() {
            return Err(link_refusal(entry));
        }
        if let Some(kind) = entry.special {
            return Err(ArchiveError::UnsafePath(format!(
                "{} ({kind} entry; special files list only)",
                entry.name
            )));
        }
        if let Encryption::Unknown(why) = entry.encryption {
            if !entry.is_dir {
                return Err(ArchiveError::Unsupported(
                    "encryption state unknown; refusing to read as plain",
                ));
            }
            let _ = why;
        }
        // Decompression-bomb budget on the declared sizes before
        // any bytes are decrypted or inflated into memory.
        // (Core's decoders additionally cap while inflating.)
        // Entries without a per-entry packed size (solid 7z) are
        // ratio-checked against the whole archive instead of not
        // at all; the denominator is larger, so this only catches
        // the classic small-archive/huge-entry bomb shape.
        let packed = entry.packed_size.or_else(|| {
            let size = self.effective_archive_size();
            (size > 0).then_some(size)
        });
        ExtractionBudget::default().check_single(entry.size, packed)?;
        let bytes = if self.format == ArchiveKind::Core(ArchiveFormat::Rar) {
            // Core re-lists with the password (header-encrypted
            // RAR5/RAR4 needs it even to reach the entry) or reads
            // through the loaded volume set; decryptable entries
            // decrypt (and unpack), others refuse honestly.
            if entry.encryption.is_encrypted() && !entry.decryptable {
                return Err(ArchiveError::Unsupported(
                    "password-protected entry (decryption not supported for this entry)",
                ));
            }
            if entry.encryption.is_encrypted() && password.is_none() {
                return Err(ArchiveError::Unsupported(
                    "password-protected entry (password required)",
                ));
            }
            match &self.rar_set {
                Some(set) => set.read_entry_with_password(index, password)?,
                None => crabby_core::rar::read_rar_entry_index_with_password(
                    &self.data, index, password,
                )?,
            }
        } else if self.format == ArchiveKind::Core(ArchiveFormat::SevenZip) {
            // Always the password-aware core reader: an
            // AES-encrypted header must decrypt even to reach an
            // unencrypted folder, and encrypted folders need the
            // password here. Without one, core refuses encrypted
            // data as password-required.
            if entry.encryption.is_encrypted() && password.is_none() {
                return Err(ArchiveError::Unsupported(
                    "password-protected entry (password required)",
                ));
            }
            crabby_core::sevenzip::read_7z_entry_index_with_password(&self.data, index, password)?
        } else if entry.encryption.is_encrypted() && entry.is_dir {
            // Encrypted empty directory: no data to decrypt,
            // agreeing with extract/convert/preview/integrity.
            // A payload-carrying encrypted dir still refuses
            // via the size check below (decoded empty != size).
            Vec::new()
        } else if entry.encryption.is_encrypted() {
            if self.format != ArchiveKind::Core(ArchiveFormat::Zip) {
                return Err(ArchiveError::Unsupported(
                    "password-protected entry (decryption not supported for this format)",
                ));
            }
            match password {
                Some(password) => decrypt_zip_entry(&self.data, index, password)?,
                None => {
                    // Strong-encryption entries cannot be
                    // opened even with a password; say that
                    // instead of prompting for one that cannot
                    // help.
                    match zip_entry_encryption(&self.data, index) {
                        Ok(kind) => match kind.refusal() {
                            Some(refusal) => return Err(refusal),
                            None => {
                                return Err(ArchiveError::Unsupported(
                                    "password-protected entry (password required)",
                                ));
                            }
                        },
                        Err(_) => {
                            return Err(ArchiveError::Unsupported(
                                "password-protected entry (password required)",
                            ));
                        }
                    }
                }
            }
        } else if matches!(
            self.format,
            ArchiveKind::Core(ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso)
        ) {
            // Read through the same container listing the user
            // saw (a plain `.a` lists its ar members; a `.deb`
            // is ArchiveKind::Deb and lists its payload).
            let entries = self.cached_container_entries(cache, &self.data)?;
            let listed = entries
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if listed.is_link() {
                return Err(link_refusal(entry));
            }
            crabby_core::containers::read_container_entry(&self.data, listed)?
        } else if self.format == ArchiveKind::Cab {
            let listed = self.cached_cab_entries(cache)?;
            let listed = listed
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            crabby_core::cab::read_cab_entry(&self.data, listed)?
        } else if self.format == ArchiveKind::Deb {
            // Through the cached payload tar: the same
            // listing the user saw, decoded once per
            // operation instead of once per entry.
            let inner = self.cached_inner(cache)?;
            let listed = self.cached_tar_entries(cache, &inner)?;
            let listed = listed
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if let Some(bytes) = tar_read_guard(listed, entry)? {
                return Ok(bytes);
            }
            crabby_core::tar::read_tar_entry(&inner, listed)?
        } else if self.format == ArchiveKind::Rpm {
            let inner = self.cached_inner(cache)?;
            let listed = self.cached_container_entries(cache, &inner)?;
            let listed = listed
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if listed.is_link() {
                return Err(link_refusal(entry));
            }
            crabby_core::containers::read_container_entry(&inner, listed)?
        } else if self.format == ArchiveKind::Lz4 {
            // Decode the stream (ratio-capped, budget-checked
            // at open) through the cache and read through the
            // same tar/single-file split the listing used.
            let inner = self.cached_inner(cache)?;
            if crabby_core::tar::looks_like_tar(&inner) {
                let listed = self.cached_tar_entries(cache, &inner)?;
                let listed = listed
                    .get(index)
                    .ok_or(ArchiveError::Invalid("archive entry index"))?;
                if let Some(bytes) = tar_read_guard(listed, entry)? {
                    return Ok(bytes);
                }
                crabby_core::tar::read_tar_entry(&inner, listed)?
            } else if index == 0 {
                (*inner).clone()
            } else {
                return Err(ArchiveError::Invalid("archive entry index"));
            }
        } else if self.format == ArchiveKind::Core(ArchiveFormat::Tar) {
            // Cached tar listing: core's index reader
            // re-listed the whole tar per entry.
            let listed = self.cached_tar_entries(cache, &self.data)?;
            let listed = listed
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if let Some(bytes) = tar_read_guard(listed, entry)? {
                return Ok(bytes);
            }
            crabby_core::tar::read_tar_entry(&self.data, listed)?
        } else if matches!(
            self.format,
            ArchiveKind::Core(
                ArchiveFormat::Gzip
                    | ArchiveFormat::Xz
                    | ArchiveFormat::Bzip2
                    | ArchiveFormat::Zstd
            )
        ) {
            // Cached wrapper decode + tar listing: the
            // generic reader re-decoded the whole wrapper
            // and re-listed its tar for every entry.
            let inner = self.cached_inner(cache)?;
            if crabby_core::tar::looks_like_tar(&inner) {
                let listed = self.cached_tar_entries(cache, &inner)?;
                let listed = listed
                    .get(index)
                    .ok_or(ArchiveError::Invalid("archive entry index"))?;
                if let Some(bytes) = tar_read_guard(listed, entry)? {
                    return Ok(bytes);
                }
                crabby_core::tar::read_tar_entry(&inner, listed)?
            } else if index == 0 {
                (*inner).clone()
            } else {
                return Err(ArchiveError::Invalid("archive entry index"));
            }
        } else if self.format == ArchiveKind::Core(ArchiveFormat::Zip) {
            // Through the cached central-directory listing:
            // core's index reader re-listed the whole
            // directory per entry (quadratic integrity /
            // extract / convert on many-entry archives).
            let listed = self.cached_zip_entries(cache)?;
            let listed = listed
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            // Judge the directory's declared sizes, not the
            // (public, forgeable) EntryView copy: shrinking
            // entry.size/packed_size must not launder a bomb
            // past the budget, and a payload-carrying dir
            // forged empty must not read as empty.
            ExtractionBudget::default()
                .check_single(listed.uncompressed_size, Some(listed.compressed_size))?;
            if listed.is_dir && listed.uncompressed_size > 0 {
                return Err(ArchiveError::Invalid(
                    "directory entry carries data; reading it would hide the payload",
                ));
            }
            if listed.method == 8 {
                // Deflate must fill its declared packed
                // size exactly: trailing padding inside the
                // extent launders the expansion ratio (the
                // budget judged the padded size) while
                // inflate ignores everything past the final
                // block. Refuse padding, verify CRC here.
                let pos = usize::try_from(listed.local_header_offset)
                    .map_err(|_| ArchiveError::Invalid("local header offset"))?;
                if self.data.get(pos..pos + 4) != Some(b"PK\x03\x04".as_slice()) {
                    return Err(ArchiveError::Invalid("bad local header signature"));
                }
                if pos.checked_add(30).is_none_or(|end| end > self.data.len()) {
                    return Err(ArchiveError::Invalid("truncated local header"));
                }
                let name_len =
                    u16::from_le_bytes([self.data[pos + 26], self.data[pos + 27]]) as usize;
                let extra_len =
                    u16::from_le_bytes([self.data[pos + 28], self.data[pos + 29]]) as usize;
                let start = pos
                    .checked_add(30 + name_len + extra_len)
                    .ok_or(ArchiveError::Invalid("truncated entry data"))?;
                let end = start
                    .checked_add(
                        usize::try_from(listed.compressed_size)
                            .map_err(|_| ArchiveError::Invalid("compressed size"))?,
                    )
                    .ok_or(ArchiveError::Invalid("truncated entry data"))?;
                let payload = self
                    .data
                    .get(start..end)
                    .ok_or(ArchiveError::Invalid("truncated entry data"))?;
                let (out, consumed) = inflate_consumed_capped(payload, listed.uncompressed_size)?;
                if consumed != payload.len() {
                    return Err(ArchiveError::Invalid(
                        "deflate stream does not fill its declared packed size (trailing padding)",
                    ));
                }
                if crate::strict::crc32(&out) != listed.crc32 {
                    return Err(ArchiveError::Invalid("crc32 mismatch"));
                }
                out
            } else {
                // Validate the data extent with checked
                // arithmetic before delegating: a ZIP64
                // compressed size near u64::MAX overflowed
                // core's start+size addition (panic).
                let pos = usize::try_from(listed.local_header_offset)
                    .map_err(|_| ArchiveError::Invalid("local header offset"))?;
                if self.data.get(pos..pos + 4) != Some(b"PK\x03\x04".as_slice())
                    || pos.checked_add(30).is_none_or(|end| end > self.data.len())
                {
                    return Err(ArchiveError::Invalid("truncated local header"));
                }
                let name_len =
                    u16::from_le_bytes([self.data[pos + 26], self.data[pos + 27]]) as usize;
                let extra_len =
                    u16::from_le_bytes([self.data[pos + 28], self.data[pos + 29]]) as usize;
                let start = pos
                    .checked_add(30 + name_len + extra_len)
                    .ok_or(ArchiveError::Invalid("truncated entry data"))?;
                let end = start
                    .checked_add(
                        usize::try_from(listed.compressed_size)
                            .map_err(|_| ArchiveError::Invalid("compressed size"))?,
                    )
                    .ok_or(ArchiveError::Invalid("truncated entry data"))?;
                if end > self.data.len() {
                    return Err(ArchiveError::Invalid("truncated entry data"));
                }
                read_zip_entry(&self.data, listed)?
            }
        } else {
            read_archive_entry(&self.data, index)?
        };
        if bytes.len() as u64 != entry.size {
            return Err(ArchiveError::Invalid(
                "decoded entry size does not match the listing",
            ));
        }
        Ok(bytes)
    }

    /// Bounded text preview of one entry for the GUI: decodes
    /// through [`ArchiveDoc::read_entry`] (so every containment
    /// and budget check applies), then classifies the first
    /// `max_bytes`. Binary entries are reported as binary with
    /// a hex head, never lossy-rendered as if they were text.
    pub fn preview_entry(&self, index: usize, max_bytes: usize) -> Result<EntryPreview> {
        self.preview_entry_with_password(index, max_bytes, None)
    }

    /// [`ArchiveDoc::preview_entry`] with an optional password
    /// for ZipCrypto / WinZip AES ZIP, AES-256 7z, and RAR5
    /// AES-256 stored entries.
    pub fn preview_entry_with_password(
        &self,
        index: usize,
        max_bytes: usize,
        password: Option<&[u8]>,
    ) -> Result<EntryPreview> {
        let entry = self
            .entries
            .get(index)
            .ok_or(ArchiveError::Invalid("archive entry index"))?;
        if entry.is_link || entry.link_kind.is_some() || entry.link_target.is_some() {
            return Err(link_refusal(entry));
        }
        if let Some(kind) = entry.special {
            return Err(ArchiveError::UnsafePath(format!(
                "{} ({kind} entry; special files list only)",
                entry.name
            )));
        }
        if entry.is_dir {
            if entry.dir_carries_payload() {
                return Err(ArchiveError::Invalid(
                    "directory entry carries data; preview would hide it",
                ));
            }
            return Ok(EntryPreview::Directory);
        }
        if entry.size > MAX_PREVIEW_ENTRY_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "preview refused: entry declares {} bytes, over the {}-byte in-memory preview cap (extract it instead)",
                entry.size, MAX_PREVIEW_ENTRY_BYTES
            )));
        }
        let bytes = self.read_entry_with_password(index, password)?;
        let head = &bytes[..bytes.len().min(max_bytes)];
        let truncated = bytes.len() > head.len();
        // Text = valid UTF-8 with no NUL/control bytes (tab and
        // newlines allowed). A multi-byte char split at the cap
        // is trimmed, not misclassified as binary.
        let text_head = match std::str::from_utf8(head) {
            Ok(t) => Some(t),
            // Only an *incomplete* multi-byte sequence at the
            // cap (error_len None) trims to the valid prefix;
            // an invalid byte inside the head is binary, even
            // when more data follows it. valid_up_to may be 0
            // (the split char starts the head): still text.
            Err(e) if truncated && e.error_len().is_none() => {
                std::str::from_utf8(&head[..e.valid_up_to()]).ok()
            }
            Err(_) => None,
        };
        // An empty head (max_bytes 0) classifies nothing:
        // binary bytes must not preview as empty text.
        let is_text = (!head.is_empty() || bytes.is_empty())
            && text_head.is_some_and(|t| {
                !t.chars().any(|c| {
                    (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_invisible_format(c)
                })
            });
        if is_text {
            Ok(EntryPreview::Text {
                text: text_head.unwrap_or_default().to_string(),
                truncated,
                total_bytes: bytes.len() as u64,
            })
        } else {
            let hex = head[..head.len().min(256)]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            Ok(EntryPreview::Binary {
                hex_head: hex,
                total_bytes: bytes.len() as u64,
            })
        }
    }

    /// Integrity-test every file entry: fully decode it (ZIP/7z CRC
    /// checks run inside core) and compare decoded length with the
    /// listed size. Encrypted entries are reported, not decoded.
    pub fn test_integrity(&self) -> IntegrityReport {
        self.test_integrity_with_password(None)
    }

    /// [`ArchiveDoc::test_integrity`] with an optional password:
    /// ZipCrypto / WinZip AES ZIP, AES-256 7z, and RAR5
    /// AES-256 / RAR4 AES-128 entries are decrypted (and
    /// unpacked) and
    /// verified (a wrong password reports FAILED, never OK);
    /// encrypted entries that cannot be decrypted (no
    /// password, ZIP strong) stay `EncryptedSkipped`.
    pub fn test_integrity_with_password(&self, password: Option<&[u8]>) -> IntegrityReport {
        self.test_integrity_cached(password, &mut PayloadCache::default())
    }

    pub(crate) fn test_integrity_cached(
        &self,
        password: Option<&[u8]>,
        cache: &mut PayloadCache,
    ) -> IntegrityReport {
        let zip_kinds = self.zip_encryptions();
        let decryptable = |pos: usize, entry: &EntryView| {
            entry.encryption.is_encrypted()
                && password.is_some()
                && ((self.format == ArchiveKind::Core(ArchiveFormat::SevenZip)
                    && entry.decryptable)
                    || (self.format == ArchiveKind::Core(ArchiveFormat::Rar) && entry.decryptable)
                    || zip_kinds
                        .as_ref()
                        .and_then(|kinds| kinds.get(pos))
                        .is_some_and(|kind| {
                            matches!(kind, ZipEncryption::Traditional | ZipEncryption::WinZipAes)
                        }))
        };
        // Whole-archive bomb budget first: testing must never
        // inflate more than extraction would be allowed to
        // write. Entries past the budget are reported FAILED
        // with the limit, not decoded.
        let mut budget = ExtractionBudget::default();
        let mut budget_error: Option<String> = None;
        for (pos, entry) in self.entries.iter().enumerate() {
            if entry.is_dir
                || entry.is_refused_kind()
                || matches!(entry.encryption, Encryption::Unknown(_))
                || (entry.encryption.is_encrypted() && !decryptable(pos, entry))
            {
                continue;
            }
            if let Err(e) = budget.check_entry(entry.size, entry.packed_size) {
                budget_error = Some(e.to_string());
                break;
            }
        }
        if budget_error.is_none() && self.effective_archive_size() > 0 {
            if let Err(e) =
                budget.check_archive_ratio(budget.total_bytes(), self.effective_archive_size())
            {
                budget_error = Some(e.to_string());
            }
        }
        let mut results = Vec::new();
        // One payload cache for the whole test: DEB/RPM/LZ4/
        // CAB payloads and the ZIP central directory
        // decode/list once, not per entry.
        for (pos, entry) in self.entries.iter().enumerate() {
            let status = if entry.is_refused_kind() {
                EntryStatus::LinkSkipped
            } else if entry.dir_carries_payload() {
                EntryStatus::Failed(
                    "directory entry carries payload bytes extraction would drop".into(),
                )
            } else if entry.is_dir {
                EntryStatus::Directory
            } else if matches!(entry.encryption, Encryption::Unknown(_)) {
                EntryStatus::EncryptedSkipped
            } else if entry.encryption.is_encrypted() && !decryptable(pos, entry) {
                EntryStatus::EncryptedSkipped
            } else if entry.is_refused_kind() {
                EntryStatus::LinkSkipped
            } else if let Some(e) = &budget_error {
                EntryStatus::Failed(format!("not tested: {e}"))
            } else {
                match self.read_entry_cached(pos, password, cache) {
                    Ok(bytes) if bytes.len() as u64 == entry.size => EntryStatus::Ok,
                    Ok(bytes) => EntryStatus::Failed(format!(
                        "size mismatch: listed {}, decoded {}",
                        entry.size,
                        bytes.len()
                    )),
                    Err(e) => EntryStatus::Failed(e.to_string()),
                }
            };
            results.push((entry.name.clone(), status));
        }
        // DEB md5sums are the package's own corruption check:
        // a payload file that decode-checks but does not
        // match its recorded MD5 (or is missing entirely) is
        // a failed integrity test, not a clean one. This
        // used to go unverified, so a tampered payload
        // tested clean.
        if self.format == ArchiveKind::Deb && budget_error.is_none() {
            match crabby_core::deb::verify_deb_md5sums(&self.data) {
                Ok(Some(report)) if !report.is_clean() => {
                    for path in report.mismatched.iter().chain(report.missing.iter()) {
                        let reason = if report.mismatched.contains(path) {
                            format!(
                                "md5sums mismatch: payload does not match recorded MD5 for {path}"
                            )
                        } else {
                            format!("md5sums lists {path} but the payload does not carry it")
                        };
                        match results
                            .iter_mut()
                            .find(|(name, _)| name.trim_start_matches("./") == path.as_str())
                        {
                            Some((_, status)) => *status = EntryStatus::Failed(reason),
                            None => results.push((path.clone(), EntryStatus::Failed(reason))),
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    results.push((
                        "md5sums".to_string(),
                        EntryStatus::Failed(format!("md5sums unreadable: {e}")),
                    ));
                }
            }
        }
        IntegrityReport { results }
    }

    /// Extract selected entry indices under `dest`. Safety contract:
    /// *every* selected entry is preflighted before anything is
    /// written — path-slip, link entries, encrypted entries,
    /// duplicate destinations, a pre-existing symlink/junction
    /// anywhere in a destination chain (internal targets and
    /// chains included), a hardlinked or non-regular
    /// destination file, a non-directory existing parent, a
    /// file/dir type clash, an
    /// `Overwrite::Fail` conflict, and the decompression-bomb
    /// budget all abort the whole operation unwritten. Writes go
    /// through core's contained extraction (O_NOFOLLOW on Unix),
    /// never `fs::write` on a lexically-joined path, so a symlink
    /// planted in `dest` cannot redirect a write outside it.
    pub fn extract(
        &self,
        indices: &[usize],
        dest: &Path,
        overwrite: Overwrite,
    ) -> Result<ExtractReport> {
        self.extract_with_password(indices, dest, overwrite, None)
    }

    /// [`ArchiveDoc::extract`] with an optional password for
    /// ZipCrypto / WinZip AES ZIP, AES-256 7z, and RAR5
    /// AES-256 / RAR4 AES-128 entries. The preflight
    /// contract is unchanged and stronger for passwords: an
    /// encrypted entry that cannot be decrypted (no
    /// password, ZIP strong) aborts before `dest` is
    /// created, and the verify pass decrypts + CRC-checks
    /// every entry before anything is written, so a wrong
    /// password leaves the destination unwritten.
    pub fn extract_with_password(
        &self,
        indices: &[usize],
        dest: &Path,
        overwrite: Overwrite,
        password: Option<&[u8]>,
    ) -> Result<ExtractReport> {
        if indices.is_empty() {
            // An empty selection is not a successful
            // extraction of nothing (and must not create the
            // destination as a side effect).
            return Err(ArchiveError::Invalid("nothing selected to extract"));
        }
        if indices.len() > MAX_LISTED_ENTRIES {
            // A selection cannot name more distinct entries
            // than a listing can hold; refuse the flood
            // before per-index work or dest creation, as
            // convert_plan already refuses it.
            return Err(ArchiveError::LimitExceeded(format!(
                "too many indices selected (cap {MAX_LISTED_ENTRIES}); split the extraction"
            )));
        }
        // A later split volume / multi-disk member cannot extract
        // on its own, however clean its listing looked.
        if self.probe.needs_other_volumes() {
            return Err(ArchiveError::Unsupported(
                "split/multi-disk archive: open the first volume with all volumes present",
            ));
        }
        // Validate names/types before creating dest at all.
        // One central-directory pass for every selected
        // encrypted ZIP entry, not one re-parse per entry.
        let zip_kinds = self.zip_encryptions();
        let mut entries: Vec<(usize, &EntryView)> = Vec::new();
        for &index in indices {
            let entry = self
                .entries
                .get(index)
                .ok_or(ArchiveError::Invalid("archive entry index"))?;
            if entry.is_link {
                return Err(link_refusal(entry));
            }
            if entry.split && self.volume_count <= 1 {
                return Err(ArchiveError::Unsupported(
                    "split entry: this archive does not hold the complete volume set",
                ));
            }
            if let Some(kind) = entry.special {
                return Err(ArchiveError::UnsafePath(format!(
                    "{} ({kind} entry; special files list only)",
                    entry.name
                )));
            }
            if entry.dir_carries_payload() {
                return Err(ArchiveError::UnsafePath(format!(
                    "{} (directory entry carries payload bytes extraction would drop)",
                    entry.name
                )));
            }
            if matches!(entry.encryption, Encryption::Unknown(_)) && !entry.is_dir {
                return Err(ArchiveError::Unsupported(
                    "encryption state unknown; refusing to extract as plain",
                ));
            }
            // An encrypted empty directory has no data to
            // decrypt and must not demand a password.
            if entry.encryption.is_encrypted() && !entry.is_dir {
                if self.format == ArchiveKind::Core(ArchiveFormat::Rar) {
                    if !entry.decryptable {
                        return Err(ArchiveError::Unsupported(
                            "password-protected entry (decryption not supported for this entry)",
                        ));
                    }
                    if password.is_none() {
                        return Err(ArchiveError::Unsupported(
                            "password-protected entry (password required)",
                        ));
                    }
                } else if self.format == ArchiveKind::Core(ArchiveFormat::SevenZip) {
                    if password.is_none() {
                        return Err(ArchiveError::Unsupported(
                            "password-protected entry (password required)",
                        ));
                    }
                } else if self.format == ArchiveKind::Core(ArchiveFormat::Zip) {
                    match zip_kinds.as_ref().and_then(|kinds| kinds.get(index)) {
                        Some(kind) => {
                            if let Some(refusal) = kind.refusal() {
                                return Err(refusal);
                            }
                        }
                        None => {
                            return Err(ArchiveError::Unsupported(
                                "password-protected entry (password required)",
                            ));
                        }
                    }
                    if password.is_none() {
                        return Err(ArchiveError::Unsupported(
                            "password-protected entry (password required)",
                        ));
                    }
                } else {
                    return Err(ArchiveError::Unsupported(
                        "password-protected entry (decryption not supported for this format)",
                    ));
                }
            }
            // Names health/strict call unsafe (bidi controls,
            // over-long, over-deep) refuse here too, before
            // dest is created; safe_join alone only judged
            // traversal, so extraction wrote what every other
            // surface refused. Root directory entries exempt.
            let root_dir = entry.is_dir && crate::analysis::is_payload_root(&entry.name);
            if !root_dir && unsafe_entry_name(&entry.name) {
                return Err(ArchiveError::UnsafePath(format!(
                    "{} (unsafe entry name; refusing to extract)",
                    entry.name
                )));
            }
            safe_join(dest, &entry.name)?;
            entries.push((index, entry));
        }
        let mut missing_dest: Vec<PathBuf> = Vec::new();
        {
            let mut cur = Some(dest);
            while let Some(dir) = cur {
                if fs::symlink_metadata(dir).is_ok() {
                    break;
                }
                missing_dest.push(dir.to_path_buf());
                cur = dir.parent();
            }
        }
        let mut dest_guard = DestCleanupGuard {
            missing: missing_dest,
            armed: true,
        };
        let dest = prepare_dest(dest)?;
        // (entry, destination, existed-before-write) — the last
        // drives rollback: a mid-write failure removes files and
        // directories this extraction created, never pre-existing
        // ones (replaced files cannot be restored; see below).
        let mut plan: Vec<(usize, &EntryView, PathBuf, bool)> = Vec::new();
        let mut seen: std::collections::HashMap<PathBuf, bool> = std::collections::HashMap::new();
        let mut folded: std::collections::HashMap<String, PathBuf> =
            std::collections::HashMap::new();
        let mut budget = ExtractionBudget::default();
        for (index, entry) in entries {
            let path = safe_join(&dest, &entry.name)?;
            // Replace must never destroy the source archive
            // itself through an entry sharing its file name
            // (convert/edit already refuse overwriting the
            // source; extraction into its own directory was
            // the remaining hole). Hardlink aliases count.
            if overwrite == Overwrite::Replace && !entry.is_dir {
                if let Some(source) = &self.path {
                    let same_path = source
                        .canonicalize()
                        .ok()
                        .is_some_and(|c| path.canonicalize().ok().as_ref() == Some(&c));
                    #[cfg(unix)]
                    let same_inode = {
                        use std::os::unix::fs::MetadataExt as _;
                        match (fs::metadata(source), fs::metadata(&path)) {
                            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
                            _ => false,
                        }
                    };
                    #[cfg(not(unix))]
                    let same_inode = false;
                    if same_path || same_inode {
                        return Err(ArchiveError::Invalid(
                            "extraction would overwrite its own source archive",
                        ));
                    }
                }
            }
            // An existing ancestor that is not a directory (a
            // regular file, fifo, ...) can never become the
            // entry's parent: refuse in preflight instead of
            // failing mid-write after earlier entries landed.
            // (Symlink ancestors already refused in
            // contained_join, internal targets included.)
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                if dir == dest || !dir.starts_with(&dest) {
                    break;
                }
                if let Ok(meta) = fs::symlink_metadata(dir) {
                    if !meta.is_dir() {
                        return Err(ArchiveError::Invalid(
                            "destination parent exists and is not a directory",
                        ));
                    }
                }
                ancestor = dir.parent();
            }
            let path = contained_join(&dest, &entry.name)?;
            // Case-insensitive destination collision: on Windows /
            // default macOS filesystems `A.txt` and `a.txt` are one
            // file, so the second entry would silently replace the
            // first even under Overwrite::Fail. Refuse up front on
            // every platform (the tree may be copied to NTFS).
            let fold = crate::analysis::destination_fold(&path.to_string_lossy());
            if let Some(prev) = folded.get(&fold) {
                if *prev != path {
                    return Err(ArchiveError::Invalid(
                        "entry destinations collide on case-insensitive filesystems",
                    ));
                }
            } else {
                folded.insert(fold, path.clone());
            }
            if let Some(&prev_is_dir) = seen.get(&path) {
                // Repeated directory entries are common in tar and
                // idempotent; dedupe them. Any duplicate involving
                // a file is a refusal (one would replace the other).
                if prev_is_dir && entry.is_dir {
                    continue;
                }
                return Err(ArchiveError::Invalid(
                    "duplicate destination in extraction selection",
                ));
            }
            seen.insert(path.clone(), entry.is_dir);
            budget.check_entry(if entry.is_dir { 0 } else { entry.size }, entry.packed_size)?;
            let mut existed = false;
            if let Ok(meta) = fs::symlink_metadata(&path) {
                existed = true;
                if entry.is_dir && !meta.is_dir() {
                    return Err(ArchiveError::Invalid(
                        "destination exists and is not a directory",
                    ));
                }
                if !entry.is_dir && meta.is_dir() {
                    return Err(ArchiveError::Invalid(
                        "destination exists and is a directory",
                    ));
                }
                if !entry.is_dir && !meta.is_file() {
                    // FIFO/device/socket at the destination:
                    // core's contained write refuses these, but
                    // only when its turn comes — preflight so
                    // nothing earlier is written first. (A
                    // symlink here already refused above.)
                    return Err(ArchiveError::UnsafePath(format!(
                        "{} (destination exists and is not a regular file)",
                        entry.name
                    )));
                }
                #[cfg(unix)]
                if !entry.is_dir && overwrite != Overwrite::Skip {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 {
                        // Multiply-linked destination: writing
                        // would truncate the same inode outside
                        // the destination. Core refuses at write
                        // time; mirror it in preflight so the
                        // whole extraction stays unwritten.
                        // Skip never writes, so it may skip it.
                        return Err(ArchiveError::UnsafePath(format!(
                            "{} (destination is hardlinked outside the extraction; refusing to truncate a shared file)",
                            entry.name
                        )));
                    }
                }
                if !entry.is_dir && overwrite == Overwrite::Fail {
                    return Err(ArchiveError::Invalid("destination file exists"));
                }
            }
            plan.push((index, entry, path, existed));
        }
        // Whole-archive ratio for formats without per-entry packed
        // sizes (solid 7z): per-entry checks above cannot see it.
        if self.effective_archive_size() > 0 {
            budget.check_archive_ratio(budget.total_bytes(), self.effective_archive_size())?;
        }
        // A file entry that is also an ancestor of another entry
        // can never extract cleanly; refuse before writing. The
        // ancestor test is case-insensitive for the same reason
        // as the destination collision check.
        // Ancestor-set lookup, not plan x plan with a fresh
        // lowercase allocation per pair (quadratic at the
        // 100k-entry cap on attacker-chosen names).
        let fold_of = |p: &Path| crate::analysis::destination_fold(&p.to_string_lossy());
        let file_folds: HashSet<String> = plan
            .iter()
            .filter(|(_, e, _, _)| !e.is_dir)
            .map(|(_, _, p, _)| fold_of(p))
            .collect();
        for (_, _, path, _) in &plan {
            let folded = fold_of(path);
            let mut ancestor = folded.as_str();
            while let Some((parent, _)) = ancestor.rsplit_once('/') {
                if file_folds.contains(parent) {
                    return Err(ArchiveError::Invalid(
                        "archive entry is both a file and a parent directory",
                    ));
                }
                ancestor = parent;
            }
        }
        // Directories this extraction may create (explicit dir
        // entries plus implicit parents) that do not exist yet:
        // rollback candidates, deepest first.
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        let mut new_dir_set: HashSet<PathBuf> = HashSet::new();
        for (_, _, path, _) in &plan {
            let mut cur = path.parent().map(|p| p.to_path_buf());
            while let Some(dir) = cur {
                if dir == dest || !dir.starts_with(&dest) {
                    break;
                }
                if fs::symlink_metadata(&dir).is_err() && new_dir_set.insert(dir.clone()) {
                    new_dirs.push(dir.clone());
                }
                cur = dir.parent().map(|p| p.to_path_buf());
            }
        }
        for (_, entry, path, existed) in &plan {
            if entry.is_dir && !existed && new_dir_set.insert(path.clone()) {
                new_dirs.push(path.clone());
            }
        }
        new_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        // Verify pass: decode every file entry (CRC checks run
        // inside core) and confirm the decoded length matches
        // the listing *before* writing anything, so a corrupt
        // or size-lying entry aborts the whole extraction
        // unwritten instead of leaving a partial tree. Decoded
        // bytes are discarded here and re-decoded on write, so
        // memory stays bounded by the largest single entry.
        // (I/O errors during the write pass itself roll back
        // files/directories this extraction created; a file it
        // replaced under Overwrite::Replace cannot be restored
        // and that limit is documented, not hidden.)
        // One payload cache across verify and write passes:
        // package payloads decode once per extraction.
        let mut cache = PayloadCache::default();
        for (index, entry, _path, existed) in &plan {
            if entry.is_dir {
                continue;
            }
            // Judge Skip by the plan-time existence the write
            // pass uses, not a fresh exists(): a file planted
            // after preflight must not skip verification and
            // then be replaced under Skip.
            if *existed && overwrite == Overwrite::Skip {
                continue;
            }
            let bytes = self.read_entry_cached(*index, password, &mut cache)?;
            if bytes.len() as u64 != entry.size {
                return Err(ArchiveError::Invalid(
                    "decoded entry size does not match the listing",
                ));
            }
        }
        let mut report = ExtractReport::default();
        let mut mtimes = MtimeRestorer::new();
        let mut created_files: Vec<PathBuf> = Vec::new();
        let write_result = (|report: &mut ExtractReport,
                             mtimes: &mut MtimeRestorer,
                             created_files: &mut Vec<PathBuf>|
         -> Result<()> {
            for (index, entry, path, existed) in &plan {
                if entry.is_dir {
                    let dir = create_contained_dir(&dest, &entry.name)?;
                    mtimes.dir(&dir, entry.modified_unix);
                    continue;
                }
                // Re-judge existence at write time: the
                // plan snapshot is stale by the verify pass.
                // A file planted after preflight must not be
                // replaced under Skip/Fail, and a file deleted
                // after preflight must not be reported skipped
                // when nothing was extracted.
                let now_exists = fs::symlink_metadata(path).is_ok();
                let mut existed_now = *existed;
                if !existed && now_exists {
                    match overwrite {
                        Overwrite::Skip => {
                            report.skipped.push(path.clone());
                            continue;
                        }
                        Overwrite::Fail => {
                            return Err(ArchiveError::Invalid("destination file exists"));
                        }
                        Overwrite::Replace => existed_now = true,
                    }
                }
                if *existed && overwrite == Overwrite::Skip && now_exists {
                    // Not written, so not stamped either: the existing
                    // file keeps its own time.
                    report.skipped.push(path.clone());
                    continue;
                }
                if *existed && !now_exists {
                    existed_now = false;
                }
                let bytes = self.read_entry_cached(*index, password, &mut cache)?;
                if bytes.len() as u64 != entry.size {
                    return Err(ArchiveError::Invalid(
                        "decoded entry size does not match the listing",
                    ));
                }
                let written = write_contained_file(&dest, &entry.name, &bytes)?;
                if !existed_now {
                    created_files.push(written.clone());
                }
                mtimes.file(&written, entry.modified_unix);
                report.bytes_written = report.bytes_written.saturating_add(bytes.len() as u64);
                report.written.push(written);
            }
            Ok(())
        })(&mut report, &mut mtimes, &mut created_files);
        if let Err(e) = write_result {
            // Roll back only what this extraction created: new
            // files first, then now-empty new directories
            // (remove_dir refuses non-empty, so anything a
            // concurrent writer placed there survives).
            for file in created_files.iter().rev() {
                let _ = fs::remove_file(file);
            }
            for dir in &new_dirs {
                let _ = fs::remove_dir(dir);
            }
            return Err(e);
        }
        // Directories stamp last (deepest first) so writing their
        // children cannot re-dirty them.
        let (restored, warnings) = mtimes.finish();
        report.mtimes_restored = restored;
        report.mtime_warnings = warnings;
        // Stored modes are never applied: name entries
        // whose stored mode is private/executable/setuid so
        // the widening (or exec loss) is not silent.
        {
            // Only files actually written: a Skip-kept file
            // was not extracted with default permissions.
            // The cap counts its tail, never drops it.
            let written: std::collections::HashSet<&Path> =
                report.written.iter().map(|p| p.as_path()).collect();
            // ZIP/7z stored modes live in format metadata,
            // not entry detail: derive them there so a
            // private ZIP mode does not widen silently.
            let format_modes: std::collections::HashMap<usize, u32> = match self.format {
                ArchiveKind::Core(ArchiveFormat::Zip) => list_zip(&self.data)
                    .map(|listed| {
                        listed
                            .iter()
                            .enumerate()
                            .map(|(i, e)| (i, e.external_attrs >> 16))
                            .collect()
                    })
                    .unwrap_or_default(),
                ArchiveKind::Core(ArchiveFormat::SevenZip) => {
                    crabby_core::sevenzip::list_7z(&self.data)
                        .map(|listed| {
                            listed
                                .iter()
                                .enumerate()
                                .filter_map(|(i, e)| e.attrib.map(|a| (i, a >> 16)))
                                .collect()
                        })
                        .unwrap_or_default()
                }
                _ => std::collections::HashMap::new(),
            };
            let mut suppressed = 0usize;
            for (index, entry, path, _) in &plan {
                if entry.is_dir || !written.contains(path.as_path()) {
                    continue;
                }
                let detail_mode = {
                    let detail = entry.detail.trim();
                    let rest = detail
                        .get(..4)
                        .filter(|head| head.eq_ignore_ascii_case("mode"))
                        .map(|_| detail[4..].trim_start_matches([' ', ':', '=']));
                    rest.and_then(|rest| rest.split_whitespace().next())
                        .filter(|mode| {
                            !mode.is_empty() && mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
                        })
                        .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                };
                // Judge both spellings: a public format mode
                // must not mask a private detail mode, nor
                // the reverse.
                let offending = |mode: u32| {
                    mode != 0 && (mode & 0o6000 != 0 || mode & 0o111 != 0 || mode & 0o044 != 0o044)
                };
                let mode = format_modes
                    .get(index)
                    .copied()
                    .filter(|mode| offending(*mode))
                    .or_else(|| detail_mode.filter(|mode| offending(*mode)));
                if let Some(mode) = mode {
                    {
                        if report.mode_warnings.len() < 64 {
                            report.mode_warnings.push(format!(
                                "{}: stored mode {mode:04o} not applied (extracted with default permissions)",
                                entry.name
                            ));
                        } else {
                            suppressed += 1;
                        }
                    }
                }
            }
            if suppressed > 0 {
                report.mode_warnings.push(format!(
                    "... and {suppressed} more mode warning(s) (truncated)"
                ));
            }
        }
        dest_guard.armed = false;
        Ok(report)
    }

    pub fn extract_all(&self, dest: &Path, overwrite: Overwrite) -> Result<ExtractReport> {
        self.extract_all_with_password(dest, overwrite, None)
    }

    /// [`ArchiveDoc::extract_all`] with an optional password.
    pub fn extract_all_with_password(
        &self,
        dest: &Path,
        overwrite: Overwrite,
        password: Option<&[u8]>,
    ) -> Result<ExtractReport> {
        let all: Vec<usize> = (0..self.entries.len()).collect();
        self.extract_with_password(&all, dest, overwrite, password)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    ArchiveOrder,
    Name,
    SizeDesc,
    SizeAsc,
    ModifiedDesc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overwrite {
    Fail,
    Skip,
    Replace,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractReport {
    pub written: Vec<PathBuf>,
    pub skipped: Vec<PathBuf>,
    pub bytes_written: u64,
    /// Entries whose stored modification time was restored
    /// exactly to disk.
    pub mtimes_restored: usize,
    /// Entries whose stored modification time could not be
    /// restored exactly (clamped/rounded/refused/failed), with
    /// what the filesystem actually holds. Empty only when every
    /// stored time landed exactly or none was stored.
    pub mtime_warnings: Vec<MtimeWarning>,
    /// Entries whose stored mode is more private (or
    /// executable) than extraction applies: stored modes
    /// are never applied, so a 0600 entry extracted under a
    /// typical umask is widened unless named here.
    pub mode_warnings: Vec<String>,
}

impl ExtractReport {
    /// Short user-facing suffix naming inexact/failed stamps, or
    /// `None` when every stored time landed exactly.
    pub fn mtime_warning_summary(&self) -> Option<String> {
        mtime_warning_summary(&self.mtime_warnings)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    Ok,
    Directory,
    EncryptedSkipped,
    LinkSkipped,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrityReport {
    pub results: Vec<(String, EntryStatus)>,
}

impl IntegrityReport {
    pub fn ok_count(&self) -> usize {
        self.results
            .iter()
            .filter(|(_, s)| *s == EntryStatus::Ok)
            .count()
    }
    pub fn failed(&self) -> Vec<&(String, EntryStatus)> {
        self.results
            .iter()
            .filter(|(_, s)| matches!(s, EntryStatus::Failed(_)))
            .collect()
    }
    /// Entries not tested (encrypted without a usable
    /// password, links/specials): a report with skips is not
    /// a clean bill of health, however many entries passed.
    pub fn skipped_count(&self) -> usize {
        self.results
            .iter()
            .filter(|(_, s)| matches!(s, EntryStatus::EncryptedSkipped | EntryStatus::LinkSkipped))
            .count()
    }
    pub fn is_clean(&self) -> bool {
        // An empty report tested nothing: not clean. A
        // report past the listing cap, or naming no entry,
        // did not come from a real integrity walk either.
        !self.results.is_empty()
            && self.results.len() <= MAX_LISTED_ENTRIES
            && self.results.iter().all(|(name, _)| !name.trim().is_empty())
            && self.failed().is_empty()
            && self.skipped_count() == 0
    }
    pub fn summary(&self) -> String {
        if self.results.is_empty() {
            return "Test: no entries tested (empty archive)".into();
        }
        if self.results.len() > MAX_LISTED_ENTRIES
            || self.results.iter().any(|(name, _)| name.trim().is_empty())
        {
            return "Test: inconsistent integrity report (not a real walk)".into();
        }
        let failed = self.failed().len();
        let encrypted = self
            .results
            .iter()
            .filter(|(_, s)| *s == EntryStatus::EncryptedSkipped)
            .count();
        let mut s = format!("Test: {} OK", self.ok_count());
        if failed > 0 {
            s += &format!(", {failed} FAILED");
        }
        if encrypted > 0 {
            s += &format!(", {encrypted} password-protected (not tested)");
        }
        let links = self
            .results
            .iter()
            .filter(|(_, s)| *s == EntryStatus::LinkSkipped)
            .count();
        if links > 0 {
            s += &format!(", {links} link/special (not tested)");
        }
        let directories = self
            .results
            .iter()
            .filter(|(_, s)| *s == EntryStatus::Directory)
            .count();
        if directories > 0 {
            s += &format!(
                ", {directories} director{}",
                if directories == 1 { "y" } else { "ies" }
            );
        }
        s
    }
}

/// Result of [`ArchiveDoc::preview_entry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryPreview {
    Directory,
    Text {
        text: String,
        truncated: bool,
        total_bytes: u64,
    },
    Binary {
        hex_head: String,
        total_bytes: u64,
    },
}

/// Special-file kind from Unix mode type bits, when present and
/// not a regular file/dir/link. Mode 0 / permission-bits-only
/// (Windows-created ZIP, ar) carries no type and is not special.
fn special_from_mode(mode: Option<u32>) -> Option<&'static str> {
    match mode.map(|m| m & 0o170000) {
        Some(0o010000) => Some("fifo"),
        Some(0o020000) => Some("character device"),
        Some(0o060000) => Some("block device"),
        Some(0o140000) => Some("socket"),
        Some(0) | Some(0o040000) | Some(0o100000) | Some(0o120000) | None => None,
        Some(_) => Some("special file"),
    }
}

/// Entry views for TAR entries (plain or unwrapped from a
/// gzip/xz/bzip2/zstd wrapper). Kind comes from the typeflag via
/// core's `list_tar`: the format-neutral listing drops it (tar
/// mode is permission bits only), which used to list symlink /
/// hardlink / device / fifo entries as ordinary empty files that
/// extraction then wrote as regular files instead of refusing.
fn tar_entry_views(data: &[u8], method: &str) -> Result<Vec<EntryView>> {
    tar_views(crabby_core::tar::list_tar(data)?, method, true)
}

/// Views for already-listed tar entries. `packed_known` is false
/// when the tar arrived inside a compressed wrapper/package
/// payload (`.deb` data member, LZ4/gzip/xz/bzip2/zstd tar):
/// per-entry packed sizes are not stored there and must not be
/// invented from the unpacked tar.
fn tar_views(
    listed: Vec<crabby_core::tar::TarEntry>,
    method: &str,
    packed_known: bool,
) -> Result<Vec<EntryView>> {
    use crabby_core::tar::TarKind;
    Ok(listed
        .into_iter()
        .enumerate()
        .map(|(index, e)| {
            let (is_link, special) = match e.kind {
                TarKind::Symlink | TarKind::Hardlink => (true, None),
                TarKind::CharDevice => (false, Some("character device")),
                TarKind::BlockDevice => (false, Some("block device")),
                TarKind::Fifo => (false, Some("fifo")),
                TarKind::Other(_) => (false, Some("special file")),
                TarKind::File | TarKind::Dir => (false, None),
            };
            let mut detail = format!("mode {:04o}", e.mode & 0o7777);
            if e.mode & 0o6000 != 0 {
                detail.push_str(" (setuid/setgid bits stored; never applied)");
            }
            if let Some(target) = &e.link_name {
                if is_link {
                    detail.push_str(&format!(", link to {target}"));
                }
            }
            if e.sparse.is_some() {
                detail.push_str(", sparse");
            }
            let is_dir = e.is_dir();
            EntryView {
                index,
                name: e.name,
                size: e.size,
                // Stored chunk bytes: exact for sparse entries
                // (the ratio budget then sees the real expansion),
                // equal to size for ordinary stored tar data.
                packed_size: if is_dir || !packed_known {
                    None
                } else {
                    Some(e.stored_size)
                },
                is_dir,
                modified_unix: Some(e.mtime),
                method: method.to_string(),
                encryption: Encryption::No,
                decryptable: false,
                is_link,
                link_kind: match e.kind {
                    TarKind::Symlink => Some("symlink"),
                    TarKind::Hardlink => Some("hardlink"),
                    _ => None,
                },
                link_target: if is_link { e.link_name.clone() } else { None },
                special,
                crc32: None,
                solid: false,
                split: false,
                detail,
            }
        })
        .collect())
}

/// Entry views for RAR entries. `volumes_complete` is true when
/// the entries are merged from a complete volume set loaded from
/// disk (split stored entries are then readable), false for a
/// lone volume's fragment listing.
fn rar_entry_views(
    entries: &[crabby_core::rar::RarEntry],
    volumes_complete: bool,
) -> Vec<EntryView> {
    entries
        .iter()
        .enumerate()
        .map(|(index, e)| {
            let method = match (e.method, e.method_byte) {
                (0xff, Some(byte)) => format!("RAR4 method byte 0x{byte:02x} (unknown)"),
                (0, _) => "Stored".to_string(),
                (1, _) => "RAR fastest".to_string(),
                (2, _) => "RAR fast".to_string(),
                (3, _) => "RAR normal".to_string(),
                (4, _) => "RAR good".to_string(),
                (5, _) => "RAR best".to_string(),
                (other, _) => format!("RAR method {other}"),
            };
            let mut detail = format!(
                "RAR {}, {} host",
                if e.is_rar5() {
                    match e.algorithm_version {
                        0 => "5.0".to_string(),
                        1 => "7.0".to_string(),
                        v => format!("unknown algorithm version {v}"),
                    }
                } else {
                    // RAR4 unpack version (15/20/26/29 recognized).
                    format!("4.x (unpack v{})", e.algorithm_version)
                },
                if e.host_os == 1 { "Unix" } else { "Windows" }
            );
            if e.solid && e.unsupported_reason().is_none() {
                detail.push_str(", solid");
            }
            if e.split {
                detail.push_str(if volumes_complete {
                    ", split across volumes"
                } else {
                    ", split across volumes (list only)"
                });
            }
            if let Some(reason) = e.unsupported_reason() {
                // Name the refused feature in the listing, the
                // same reason read/integrity/extract report. A
                // decryptable encrypted entry has no reason: it
                // prompts for its password instead.
                detail.push_str(", lists only: ");
                detail.push_str(reason);
            } else if e.method != 0 && !e.is_readable() && !e.encrypted {
                detail.push_str(", compressed entry lists only");
            }
            if e.blake2sp().is_some() {
                detail.push_str(", BLAKE2sp hash");
            }
            if e.checksum_tweaked() {
                detail.push_str(", tweaked checksums");
            }
            if let Some(target) = &e.link_target {
                detail.push_str(&format!(", link to {target}"));
            }
            EntryView {
                index,
                name: e.name.clone(),
                size: e.size,
                packed_size: Some(e.packed_size),
                is_dir: e.is_dir,
                modified_unix: e.mtime_unix,
                method,
                encryption: if e.encrypted {
                    Encryption::Yes
                } else {
                    Encryption::No
                },
                decryptable: e.is_decryptable(),
                is_link: e.link_target.is_some(),
                // Core keeps the target but not the redirection
                // type, so the kind stays the honest generic.
                link_kind: e.link_target.as_ref().map(|_| "link"),
                link_target: e.link_target.clone(),
                special: None,
                crc32: e.crc32(),
                solid: e.solid,
                split: e.split,
                detail,
            }
        })
        .collect()
}

/// Views for ar/cpio/ISO container entries, and for an RPM's
/// cpio payload. `packed_known` is false for the RPM payload
/// (compressed as a whole; per-entry packed sizes not stored).
fn container_views(
    listed: Vec<crabby_core::containers::ContainerEntry>,
    method: &str,
    packed_known: bool,
) -> Vec<EntryView> {
    listed
        .into_iter()
        .enumerate()
        .map(|(index, e)| {
            let mut detail = e.detail.clone();
            if let Some(target) = &e.link_target {
                if !detail.is_empty() {
                    detail.push_str(", ");
                }
                detail.push_str(&format!("link to {target}"));
            }
            EntryView {
                index,
                name: e.name.clone(),
                size: e.size,
                packed_size: if e.is_dir || !packed_known {
                    None
                } else {
                    Some(e.size)
                },
                is_dir: e.is_dir,
                modified_unix: e.modified_unix,
                method: method.to_string(),
                encryption: Encryption::No,
                decryptable: false,
                is_link: e.is_link(),
                link_kind: if e.mode.is_some_and(|m| m & 0o170000 == 0o120000) {
                    Some("symlink")
                } else if e.link_target.is_some() {
                    Some("link")
                } else {
                    None
                },
                link_target: e.link_target.clone(),
                // A multiply-linked cpio entry whose carrier
                // is absent lists with this exact detail and
                // size 0: it is missing content, not an
                // empty file, and must refuse like a special.
                special: if e.detail == "hardlink; data carried by another entry" {
                    Some("dangling hardlink (carrier missing)")
                } else {
                    special_from_mode(e.mode)
                },
                crc32: None,
                solid: false,
                split: false,
                detail,
            }
        })
        .collect()
}

/// Entry name for a single-file wrapper stream that stores
/// no name of its own: the display name minus the wrapper
/// extension (`notes.txt.xz` -> `notes.txt`), never a bare
/// invented "data" when the name says what the file is. A
/// traversal-shaped display name stays traversal-shaped in
/// the listing, so health/extraction judge it as such
/// instead of the name being silently laundered to its
/// basename. `None` when nothing usable remains.
fn wrapper_entry_name(display_name: &str, extensions: &[&str]) -> Option<String> {
    let base = display_name;
    let lower = base.to_ascii_lowercase();
    let mut stem = base;
    for ext in extensions {
        if lower.ends_with(ext) && base.len() > ext.len() {
            stem = &base[..base.len() - ext.len()];
            break;
        }
    }
    let stem = stem.trim();
    (!stem.is_empty() && stem != "." && stem != "..").then(|| stem.to_string())
}

fn build_entries(
    format: ArchiveKind,
    display_name: &str,
    data: &[u8],
    password: Option<&[u8]>,
) -> Result<Vec<EntryView>> {
    refuse_declared_bomb(format, data)?;
    match format {
        ArchiveKind::Cab => Ok(crabby_core::cab::list_cab(data)?
            .into_iter()
            .enumerate()
            .map(|(index, e)| EntryView {
                index,
                // Cabinet names use backslash separators; the
                // listing/extraction model is slash-separated
                // (a literal backslash name would extract as
                // one flat file on Unix and a tree on Windows).
                name: e.name.replace('\\', "/"),
                size: e.size,
                // Folder-compressed as a whole: per-entry
                // packed size is not stored, never invented.
                packed_size: None,
                is_dir: e.is_dir,
                modified_unix: e.modified_unix,
                method: e.compression.label().to_string(),
                encryption: Encryption::No,
                decryptable: false,
                is_link: false,
                link_kind: None,
                link_target: None,
                // Quantum/LZX/continued entries list only;
                // `special` carries the named refusal through
                // read/extract/convert/integrity.
                special: e.unsupported_reason(),
                crc32: None,
                solid: false,
                split: e.folder.is_none(),
                detail: e.detail.clone(),
            })
            .collect()),
        ArchiveKind::Deb => {
            // Entries are the data payload's, like core's
            // format-neutral facade; control members and
            // maintainer scripts are metadata (see
            // `package_lines`), never payload rows and never
            // executed.
            let info = crabby_core::deb::deb_info(data)?;
            let payload = crabby_core::deb::deb_payload(data)?;
            tar_views(
                crabby_core::tar::list_tar(&payload)?,
                &format!("tar ({})", info.data_compression),
                false,
            )
        }
        ArchiveKind::Rpm => Ok(container_views(
            crabby_core::rpm::list_rpm(data)?,
            "cpio (rpm payload)",
            false,
        )),
        ArchiveKind::Lz4 => {
            // Ratio-bounded decode cap: a bomb stream is
            // refused during decode, not after allocating
            // its full expansion (see `wrapper_decode_cap`).
            let inner =
                crabby_core::lz4::decode_lz4_capped(data, wrapper_decode_cap(data.len() as u64))?;
            let budget = ExtractionBudget::default();
            budget.check_single(inner.len() as u64, None)?;
            budget.check_archive_ratio(inner.len() as u64, data.len() as u64)?;
            if crabby_core::tar::looks_like_tar(&inner) {
                // Per-entry packed sizes are not stored in a
                // wrapper stream; reporting the unpacked tar
                // stored size invented a denominator that
                // laundered ratio/health checks.
                tar_views(crabby_core::tar::list_tar(&inner)?, "LZ4", false)
            } else {
                // Single wrapped file: name it from the stream
                // name (`notes.txt.lz4` -> `notes.txt`), never
                // a bare invented "data" when the name says.
                let name = wrapper_entry_name(display_name, &[".lz4"])
                    .unwrap_or_else(|| "data".to_string());
                Ok(vec![EntryView {
                    index: 0,
                    name,
                    size: inner.len() as u64,
                    packed_size: Some(data.len() as u64),
                    is_dir: false,
                    modified_unix: None,
                    method: "LZ4".into(),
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
                }])
            }
        }
        ArchiveKind::Core(ArchiveFormat::Zip) => {
            let listed = list_zip(data)?;
            Ok(listed
                .into_iter()
                .enumerate()
                .map(|(index, e)| {
                    // Core carries the central flags (ZIP64
                    // included) and the one classification:
                    // method 99 AES, else bit 6 strong, else
                    // bit 0 traditional. Re-walking the
                    // directory here reported every genuine
                    // ZIP64 entry as unknown encryption and
                    // missed strong-only entries entirely.
                    let encryption = match e.encryption() {
                        ZipEncryption::None => Encryption::No,
                        _ => Encryption::Yes,
                    };
                    let unix_mode = e.external_attrs >> 16;
                    EntryView {
                        index,
                        name: e.name,
                        size: e.uncompressed_size,
                        packed_size: Some(e.compressed_size),
                        is_dir: e.is_dir,
                        modified_unix: e.modified_unix,
                        method: zip_method_label(e.method),
                        encryption,
                        decryptable: false,
                        is_link: unix_mode & 0o170000 == 0o120000,
                        link_kind: (unix_mode & 0o170000 == 0o120000).then_some("symlink"),
                        // Target is the entry contents; listing
                        // does not decode it.
                        link_target: None,
                        special: special_from_mode(Some(unix_mode)),
                        crc32: Some(e.crc32),
                        solid: false,
                        split: false,
                        detail: format!("CRC-32 {:08x}", e.crc32),
                    }
                })
                .collect())
        }
        ArchiveKind::Core(ArchiveFormat::Rar) => Ok(rar_entry_views(
            &crabby_core::rar::list_rar_with_password(data, password)?,
            false,
        )),
        ArchiveKind::Core(ArchiveFormat::SevenZip) => Ok(
            crabby_core::sevenzip::list_7z_with_password(data, password)?
                .into_iter()
                .enumerate()
                .map(|(index, e)| {
                    let mut detail = String::new();
                    if e.solid {
                        detail.push_str("solid folder");
                        if let Some(folder_packed) = e.folder_packed_size {
                            detail.push_str(&format!(
                                ", {} packed total (per-entry size not stored)",
                                format_size(folder_packed)
                            ));
                        }
                    }
                    if e.is_anti {
                        if !detail.is_empty() {
                            detail.push_str(", ");
                        }
                        detail.push_str("anti item (deletion marker)");
                    }
                    if let Some(crc) = e.crc32 {
                        if !detail.is_empty() {
                            detail.push_str(", ");
                        }
                        detail.push_str(&format!("CRC-32 {crc:08x}"));
                    }
                    EntryView {
                        index,
                        name: e.name.clone(),
                        size: e.size,
                        packed_size: e.packed_size,
                        is_dir: e.is_dir,
                        modified_unix: e.mtime_unix,
                        method: e.method.clone(),
                        encryption: if e.encrypted {
                            Encryption::Yes
                        } else {
                            Encryption::No
                        },
                        decryptable: e.encrypted,
                        is_link: e
                            .attrib
                            .map(|a| (a >> 16) & 0o170000 == 0o120000)
                            .unwrap_or(false),
                        link_kind: e
                            .attrib
                            .is_some_and(|a| (a >> 16) & 0o170000 == 0o120000)
                            .then_some("symlink"),
                        link_target: None,
                        special: if e.is_anti {
                            Some("anti item (deletion marker)")
                        } else {
                            special_from_mode(e.attrib.map(|a| a >> 16))
                        },
                        crc32: e.crc32,
                        solid: e.solid,
                        split: false,
                        detail,
                    }
                })
                .collect(),
        ),
        ArchiveKind::Core(
            format @ (ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso),
        ) => Ok(container_views(
            crabby_core::archive::list_container(format, data)?,
            "Stored",
            true,
        )),
        // TAR and the single-file wrappers have no password feature.
        ArchiveKind::Core(ArchiveFormat::Tar) => tar_entry_views(data, "TAR"),
        _ => {
            // Single-file wrapper (gzip/xz/bzip2/zstd), possibly
            // tar-wrapping. Unwrap here instead of via core's
            // format-neutral listing so tar entry kinds (link /
            // device / fifo) survive; budget checks mirror core's
            // unwrap: total cap + whole-archive ratio, gzip capped
            // during inflate.
            let (inner, name, mtime) = match format {
                ArchiveKind::Core(ArchiveFormat::Gzip) => (
                    crabby_core::tar::gunzip_capped(data, wrapper_decode_cap(data.len() as u64))?,
                    // Stored FNAME wins; without one, the
                    // display name still says what this is.
                    crabby_core::tar::gzip_filename(data)
                        .or_else(|| wrapper_entry_name(display_name, &[".gz", ".tgz"])),
                    crabby_core::tar::gzip_mtime(data)
                        .filter(|&m| m != 0)
                        .map(|m| m as i64),
                ),
                ArchiveKind::Core(ArchiveFormat::Xz) => (
                    crabby_core::xz::decode_xz(data)?,
                    wrapper_entry_name(display_name, &[".xz", ".txz"]),
                    None,
                ),
                ArchiveKind::Core(ArchiveFormat::Bzip2) => (
                    crabby_core::bzip2::decode_bzip2(data)?,
                    wrapper_entry_name(display_name, &[".bz2", ".tbz2"]),
                    None,
                ),
                ArchiveKind::Core(ArchiveFormat::Zstd) => (
                    crabby_core::zstd::decode_zstd(data)?,
                    wrapper_entry_name(display_name, &[".zst"]),
                    None,
                ),
                _ => return Err(ArchiveError::Unsupported("archive format")),
            };
            let budget = ExtractionBudget::default();
            budget.check_single(inner.len() as u64, None)?;
            budget.check_archive_ratio(inner.len() as u64, data.len() as u64)?;
            if crabby_core::tar::looks_like_tar(&inner) {
                // As with LZ4/DEB: wrapper streams store no
                // per-entry packed size; never invent one
                // from the unpacked tar.
                tar_views(crabby_core::tar::list_tar(&inner)?, format.label(), false)
            } else {
                Ok(vec![EntryView {
                    index: 0,
                    name: name.unwrap_or_else(|| "data".to_string()),
                    size: inner.len() as u64,
                    packed_size: Some(data.len() as u64),
                    is_dir: false,
                    modified_unix: mtime,
                    method: format.label().into(),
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
                }])
            }
        }
    }
}

// ---------- create archive ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateFormat {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarBz2,
    SevenZip,
}

impl CreateFormat {
    pub fn label(&self) -> &'static str {
        match self {
            CreateFormat::Zip => "ZIP",
            CreateFormat::Tar => "TAR",
            CreateFormat::TarGz => "TAR.GZ",
            CreateFormat::TarXz => "TAR.XZ",
            CreateFormat::TarBz2 => "TAR.BZ2",
            CreateFormat::SevenZip => "7Z",
        }
    }
    pub fn extension(&self) -> &'static str {
        match self {
            CreateFormat::Zip => "zip",
            CreateFormat::Tar => "tar",
            CreateFormat::TarGz => "tar.gz",
            CreateFormat::TarXz => "tar.xz",
            CreateFormat::TarBz2 => "tar.bz2",
            CreateFormat::SevenZip => "7z",
        }
    }
    pub fn next(&self) -> Self {
        match self {
            CreateFormat::Zip => CreateFormat::Tar,
            CreateFormat::Tar => CreateFormat::TarGz,
            CreateFormat::TarGz => CreateFormat::TarXz,
            CreateFormat::TarXz => CreateFormat::TarBz2,
            CreateFormat::TarBz2 => CreateFormat::SevenZip,
            CreateFormat::SevenZip => CreateFormat::Zip,
        }
    }
    /// ZIP/TAR/TAR.GZ/TAR.XZ/TAR.BZ2/7z are writable today
    /// (TAR.BZ2 via this crate's own bzip2 encoder); RAR
    /// is read-only (proprietary, unpublished compression) and
    /// ar/cpio/ISO are read-only containers, deliberately not
    /// offered for creation.
    pub fn all() -> [CreateFormat; 6] {
        [
            CreateFormat::Zip,
            CreateFormat::Tar,
            CreateFormat::TarGz,
            CreateFormat::TarXz,
            CreateFormat::TarBz2,
            CreateFormat::SevenZip,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionLevel {
    Store,
    Fast,
    Normal,
    Maximum,
}

impl CompressionLevel {
    pub fn label(&self) -> &'static str {
        match self {
            CompressionLevel::Store => "Store (no compression)",
            CompressionLevel::Fast => "Fast",
            CompressionLevel::Normal => "Normal",
            CompressionLevel::Maximum => "Maximum",
        }
    }
    pub fn next(&self) -> Self {
        match self {
            CompressionLevel::Store => CompressionLevel::Fast,
            CompressionLevel::Fast => CompressionLevel::Normal,
            CompressionLevel::Normal => CompressionLevel::Maximum,
            CompressionLevel::Maximum => CompressionLevel::Store,
        }
    }
    /// DEFLATE/LZMA effort tier for this level.
    pub fn effort(&self) -> u8 {
        match self {
            CompressionLevel::Store => 0,
            CompressionLevel::Fast => 1,
            CompressionLevel::Normal => 6,
            CompressionLevel::Maximum => 9,
        }
    }
    pub fn compresses(&self) -> bool {
        !matches!(self, CompressionLevel::Store)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateSpec {
    pub format: CreateFormat,
    pub level: CompressionLevel,
}

impl Default for CreateSpec {
    fn default() -> Self {
        Self {
            format: CreateFormat::Zip,
            level: CompressionLevel::Normal,
        }
    }
}

/// One file/dir to place in a new archive (read into memory; P1 is
/// desktop-utility scale, streaming is a follow-up).
#[derive(Clone, PartialEq, Eq)]
pub struct CreateItem {
    pub archive_name: String,
    pub data: Vec<u8>,
    pub is_dir: bool,
    /// Source modification time, Unix seconds (whole seconds;
    /// sub-second precision is not carried). `None` when unknown
    /// (in-memory/sample items): ZIP then writes the DOS epoch,
    /// TAR writes mtime 0, and 7z leaves MTime undefined for the
    /// entry. Queue expansion fills this from the source file or
    /// directory on disk, including pre-1970 times.
    pub modified_unix: Option<i64>,
}

/// Manual Debug: item data is payload, never log material.
impl std::fmt::Debug for CreateItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateItem")
            .field("archive_name", &self.archive_name)
            .field("data_len", &self.data.len())
            .field("is_dir", &self.is_dir)
            .field("modified_unix", &self.modified_unix)
            .finish()
    }
}

/// `SystemTime` -> Unix seconds, keeping pre-1970 times negative
/// instead of dropping them.
fn system_time_to_unix(t: std::time::SystemTime) -> Option<i64> {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|secs| -secs),
    }
}

/// Build real archive bytes. Names are validated with the same
/// path-slip rules as extraction; duplicates are rejected.
pub fn create_archive(spec: CreateSpec, items: &[CreateItem]) -> Result<Vec<u8>> {
    // Caps in the writer itself, not only in queue/convert
    // callers: a direct API caller must not be able to make the
    // in-memory writers hold unbounded input. Checked arithmetic
    // on the byte total; a directory item carrying data would
    // silently drop it in every writer, so refuse it by name.
    if items.len() > MAX_CREATE_ITEMS {
        return Err(ArchiveError::LimitExceeded(format!(
            "more than {MAX_CREATE_ITEMS} items for one archive"
        )));
    }
    let mut total: u64 = 0;
    for item in items {
        // An mtime outside the representable range every
        // writer shares (year 0001..=9999) would clamp
        // silently or overflow a writer; refuse by name.
        if item
            .modified_unix
            .is_some_and(|t| !(-62_135_596_800..=253_402_300_799).contains(&t))
        {
            return Err(ArchiveError::Invalid(
                "modification time outside the representable range",
            ));
        }
        if item.is_dir && !item.data.is_empty() {
            return Err(ArchiveError::Invalid(
                "directory entry carries data that would be dropped",
            ));
        }
        total = total
            .checked_add(item.data.len() as u64)
            .ok_or_else(|| ArchiveError::LimitExceeded("queued size overflow".into()))?;
        if total > MAX_CREATE_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "items exceed the {} in-memory create limit",
                format_size(MAX_CREATE_BYTES)
            )));
        }
    }
    // One preflight for GUI report and writer alike: unsafe,
    // duplicate, case-colliding, Windows-hostile, and
    // file-is-parent names are refused before any bytes exist.
    let preflight = preflight_create(items);
    if let Some(problem) = preflight.problems.first() {
        return Err(ArchiveError::Invalid(match problem {
            CreateProblem::Empty => "nothing to archive",
            CreateProblem::UnsafeName(_) => "unsafe archive entry name",
            CreateProblem::DuplicateName(_) => "duplicate archive entry name",
            CreateProblem::CaseCollision(..) => {
                "entry names collide on case-insensitive filesystems"
            }
            CreateProblem::FileIsParent(_) => "archive entry is both a file and a parent directory",
            CreateProblem::WindowsHostile(_) => "entry name Windows cannot extract as-is",
            CreateProblem::DirWithData(_) => "directory entry carries data that would be dropped",
            CreateProblem::FolderShapedFile(_) => "file entry is named like a folder",
            CreateProblem::TooManyItems => "too many items for one archive",
            CreateProblem::TooLarge => "items exceed the in-memory create limit",
            CreateProblem::Truncated(_) => "too many create problems",
        }));
    }
    // Store the destination the preflight judged, not the
    // spelling noise it normalized away: `a//./b.txt`,
    // and a `.` payload-root directory were
    // stored verbatim while every checker judged the
    // canonical destination. (Backslash is refused by
    // the preflight: it is a different name, proof3.)
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let canonical: Vec<CreateItem> = items
        .iter()
        .filter(|item| {
            // Duplicate payload-free folders dedupe (the
            // preflight judges them ready as one folder).
            !item.is_dir || seen_dirs.insert(crate::analysis::destination_key(&item.archive_name))
        })
        .map(|item| {
            let key = crate::analysis::destination_key(&item.archive_name);
            let archive_name = if key.is_empty() {
                "./".to_string()
            } else if item.is_dir {
                format!("{key}/")
            } else {
                key
            };
            CreateItem {
                archive_name,
                ..item.clone()
            }
        })
        .collect();
    let items = &canonical[..];
    for item in items {
        safe_join(Path::new("/__crabby_archive__"), &item.archive_name)?;
    }
    match spec.format {
        CreateFormat::Zip => {
            let mut w = ZipWriter::new();
            w.set_level(spec.level.effort());
            for item in items {
                if item.is_dir {
                    w.add_dir_with_mtime(&item.archive_name, item.modified_unix);
                } else {
                    w.add_file_with_mtime(
                        &item.archive_name,
                        &item.data,
                        spec.level.compresses(),
                        item.modified_unix,
                    );
                }
            }
            Ok(w.finish())
        }
        CreateFormat::SevenZip => {
            let mut w = SevenZipWriter::new();
            for item in items {
                if item.is_dir {
                    w.add_dir_with_mtime(&item.archive_name, item.modified_unix);
                } else {
                    w.add_file_with_mtime(&item.archive_name, &item.data, item.modified_unix);
                }
            }
            // Store level = Copy coder; other levels LZMA-code the
            // solid folder (falling back to Copy when LZMA would
            // grow it, inside the writer).
            Ok(w.finish_with_coder_level(
                if spec.level.compresses() {
                    SevenZipCoder::Lzma
                } else {
                    SevenZipCoder::Copy
                },
                spec.level.effort(),
            ))
        }
        CreateFormat::Tar | CreateFormat::TarGz | CreateFormat::TarXz | CreateFormat::TarBz2 => {
            let mut w = TarWriter::new();
            for item in items {
                // TAR mtime is a plain i64 field (pax beyond the
                // octal range); unknown writes 0, the format's
                // reproducible-archive convention.
                let mtime = item.modified_unix.unwrap_or(0);
                if item.is_dir {
                    w.add_dir(&item.archive_name, 0o755, mtime);
                } else {
                    w.add_file(&item.archive_name, &item.data, 0o644, mtime);
                }
            }
            let tar = w.finish();
            if spec.format == CreateFormat::TarBz2 {
                // Own bzip2 encoder (bzip2_write): level tier is
                // the block-size digit. Store still emits a valid
                // bzip2 stream at the smallest block size (never
                // plain tar under a .tar.bz2 name); bzip2 has no
                // stored-block mode to offer instead.
                let digit = match spec.level {
                    CompressionLevel::Store | CompressionLevel::Fast => 1,
                    CompressionLevel::Normal => 6,
                    CompressionLevel::Maximum => 9,
                };
                Ok(bzip2_write::encode_bzip2(&tar, digit))
            } else if spec.format == CreateFormat::TarXz {
                // Dictionary window grows with the level tier;
                // Store still emits a valid xz stream, with
                // uncompressed LZMA2 chunks (never plain tar
                // under a .tar.xz name).
                let dict = match spec.level {
                    CompressionLevel::Store | CompressionLevel::Fast => 1 << 20,
                    CompressionLevel::Normal => 8 << 20,
                    CompressionLevel::Maximum => 64 << 20,
                };
                crabby_core::xz::encode_xz(&tar, dict, spec.level.compresses())
            } else if spec.format == CreateFormat::TarGz {
                // Store level still emits a real gzip member
                // (stored DEFLATE blocks): plain tar bytes under
                // a .tar.gz name would be a mislabeled archive
                // every other tool rejects.
                Ok(gzip_level(&tar, 0, None, spec.level.effort()))
            } else {
                Ok(tar)
            }
        }
    }
}

/// Modification times the output format could not carry
/// exactly (ZIP DOS time clamps pre-1980 / post-2107 and
/// rounds to 2-second steps): counted and named, so a
/// conversion never reports a clean carry-over of times it
/// silently changed. Unknown (`None`) source times are the
/// writer's documented default, not a clamp.
pub(crate) fn mtime_clamp_warnings(items: &[CreateItem], reopened: &ArchiveDoc) -> Vec<String> {
    let clamped = items
        .iter()
        .zip(reopened.entries.iter())
        .filter(|(item, entry)| {
            item.modified_unix.is_some() && item.modified_unix != entry.modified_unix
        })
        .count();
    if clamped == 0 {
        Vec::new()
    } else {
        vec![format!(
            "{clamped} modification time(s) could not be represented exactly in the output format and were clamped/rounded"
        )]
    }
}

/// Reopen verification for convert/edit: the output must
/// carry exactly the items it claims — same names (modulo
/// `./`/`//` spelling noise and directory trailing slash;
/// a backslash name stored as a separator is a different
/// name), same kinds, same bytes — not merely the same
/// entry count and total, which a name/content-mangling
/// writer passed while the report said "verified".
pub(crate) fn verify_reopened(
    reopened: &ArchiveDoc,
    items: &[CreateItem],
    total_unpacked: u64,
) -> bool {
    // One cache across integrity + verification reads:
    // fresh caches re-listed the ZIP central directory
    // (and re-decoded package payloads) per pass/entry.
    let mut cache = PayloadCache::default();
    if reopened.entries.len() != items.len()
        || reopened.total_unpacked() != total_unpacked
        || !reopened.test_integrity_cached(None, &mut cache).is_clean()
    {
        return false;
    }
    let key = |name: &str| -> String {
        name.split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect::<Vec<_>>()
            .join("/")
    };
    reopened
        .entries
        .iter()
        .enumerate()
        .zip(items.iter())
        .all(|((pos, entry), item)| {
            key(&entry.name) == key(&item.archive_name)
                && entry.is_dir == item.is_dir
                && entry.size == item.data.len() as u64
                && (item.is_dir
                    || reopened
                        .read_entry_cached(pos, None, &mut cache)
                        .is_ok_and(|bytes| bytes == item.data))
        })
}

// ---------- convert / repack ----------

/// Preflight for converting (repacking) an opened archive into
/// a writable format: what would be carried over, and every
/// reason it cannot be. Computed from the listing alone (no
/// entry is decoded), so the GUI dialog and the agent facade
/// can show the same verdict before anything is read or written.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConvertPlan {
    /// Entry indices that would be carried over (deduplicated,
    /// archive order).
    pub indices: Vec<usize>,
    pub files: usize,
    pub directories: usize,
    pub total_unpacked: u64,
    /// Password-protected entries in the selection. They convert
    /// only with the password, and the output is NOT encrypted
    /// (encrypted writing is not offered by policy) — callers
    /// must surface that before converting.
    pub encrypted: usize,
    /// Human-readable refusal reasons; empty means ready.
    /// Link entries, undecryptable/unknown encryption, unsafe /
    /// duplicate / case-colliding / Windows-hostile names, and
    /// cap overruns are all named here, never silently dropped
    /// or renamed.
    pub problems: Vec<String>,
}

impl ConvertPlan {
    pub fn is_ready(&self) -> bool {
        // A default/forged plan selected nothing, and an
        // internally inconsistent one (counts that do not
        // describe the selection, duplicate indices) is
        // not ready either.
        self.problems.is_empty()
            && !self.indices.is_empty()
            && self
                .files
                .checked_add(self.directories)
                .is_some_and(|n| n == self.indices.len())
            // Deduplicated in archive order, as documented:
            // strictly increasing, never a forged reorder.
            && self.indices.windows(2).all(|w| w[0] < w[1])
            && self.encrypted <= self.files
            && self.indices.len() <= MAX_CREATE_ITEMS
            && self.indices.iter().all(|&i| i < MAX_LISTED_ENTRIES)
            // total_unpacked accumulates from files only.
            && (self.files > 0 || self.total_unpacked == 0)
            && self.total_unpacked <= MAX_CREATE_BYTES
    }
    pub fn summary(&self) -> String {
        if self.is_ready() {
            format!(
                "Ready: {} file(s), {} folder(s), {}{}",
                self.files,
                self.directories,
                format_size(self.total_unpacked),
                if self.encrypted > 0 {
                    format!(
                        "; {} password-protected (output will not be encrypted)",
                        self.encrypted
                    )
                } else {
                    String::new()
                }
            )
        } else {
            format!(
                "Cannot convert: {}",
                bounded_problem_summary(&self.problems)
            )
        }
    }
}

/// What a finished conversion actually did. The output was
/// reopened and integrity-tested before this report exists, so
/// `verified_entries` is the reopened listing count, not a hope.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConvertReport {
    pub files: usize,
    pub directories: usize,
    /// Unpacked bytes carried over.
    pub bytes_in: u64,
    /// Size of the new archive.
    pub bytes_out: u64,
    /// Entries that were decrypted for the conversion (the
    /// output carries them unencrypted).
    pub encrypted_decrypted: usize,
    pub verified_entries: usize,
    pub warnings: Vec<String>,
}

impl ConvertReport {
    pub fn summary(&self, format: CreateFormat) -> String {
        let expected = self.files.checked_add(self.directories);
        // An empty conversion or zero-byte output cannot
        // have been reopened and verified, however the
        // counts line up.
        let plausible = expected.is_some_and(|n| n > 0 && n <= MAX_CREATE_ITEMS)
            && self.bytes_out > 0
            && self.bytes_out <= MAX_ARCHIVE_BYTES
            && self.bytes_in <= MAX_CREATE_BYTES
            && (self.files > 0 || self.bytes_in == 0);
        let verified = if plausible
            && expected == Some(self.verified_entries)
            && self.encrypted_decrypted <= self.files
        {
            "verified by reopening".to_string()
        } else {
            format!(
                "{} entries claimed verified (inconsistent with entry counts; not verified)",
                self.verified_entries
            )
        };
        format!(
            "Converted {} file(s) and {} folder(s) ({}) to {} ({}, {}){}",
            self.files,
            self.directories,
            format_size(self.bytes_in),
            format.label(),
            format_size(self.bytes_out),
            verified,
            if self.encrypted_decrypted > 0 && self.encrypted_decrypted <= self.files {
                format!(
                    " — {} entr{} decrypted; the new archive is NOT password-protected",
                    self.encrypted_decrypted,
                    if self.encrypted_decrypted == 1 {
                        "y was"
                    } else {
                        "ies were"
                    }
                )
            } else {
                String::new()
            }
        ) + &warnings_suffix(&self.warnings)
    }
}

/// Bounded warning suffix for report summaries: warnings
/// that reach no surface are warnings not given.
pub(crate) fn warnings_suffix(warnings: &[String]) -> String {
    if warnings.is_empty() {
        String::new()
    } else {
        format!("; warning(s): {}", bounded_problem_summary(warnings))
    }
}

/// Output file name for a conversion: source stem (known archive
/// extensions stripped, `.tar.gz`-style doubles included) plus
/// `-converted.<ext>`. Collision handling is the caller's (the
/// writer itself never overwrites).
pub fn converted_name(display_name: &str, spec: CreateSpec) -> String {
    // Display names are archive-controlled at the API level:
    // never carry directory components (or control bytes)
    // into a name callers join onto a base directory.
    // Bound the work: only the tail can survive the
    // 255-byte component cap below, so a flood display
    // name is not scanned/cloned whole.
    let mut tail_start = display_name.len().saturating_sub(4096);
    while !display_name.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let display_name = &display_name[tail_start..];
    let base = display_name
        .rsplit(['/', '\\', '\u{ff0f}', '\u{ff3c}', '\u{fe68}'])
        .next()
        .unwrap_or(display_name);
    // Fullwidth/small-form dot is an extension dot other
    // toolchains normalize; judge the stem on the
    // normalized form. Compatibility spellings (math
    // alphanumeric, circled, homoglyph skeleton) likewise
    // fold to the plain name they render as.
    let mut base_owned = String::new();
    for c in base.chars() {
        if !crate::analysis::compatibility_fold_char(c, &mut base_owned) {
            base_owned.push(c);
        }
    }
    let base = base_owned.as_str();
    let cleaned: String =
        base.chars()
            .map(|c| {
                if c.is_control()
                || is_invisible_format(c)
                // Windows-illegal filename characters
                // (the colon is also the ADS separator):
                // the result is joined onto a directory.
                || matches!(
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
                )
                // Unicode spaces are not name characters a
                // joined output path may carry at its edges.
                || matches!(
                    c,
                    '\u{00a0}'
                        | '\u{1680}'
                        | '\u{2000}'..='\u{200a}'
                        | '\u{202f}'
                        | '\u{205f}'
                        | '\u{3000}'
                ) {
                    '-'
                } else {
                    c
                }
            })
            .collect();
    let name = cleaned.trim_end_matches(" (sample)");
    // Trailing dots/spaces are stripped by the destination
    // filesystem; judge the extension on the name that
    // will actually land.
    let name = name.trim_end_matches(['.', ' ']);
    // Split-volume suffixes (`.001`, `.01`, `.part1`) and
    // stacked archive extensions (`a.zip.7z`, `a.tar.gz.zip`,
    // `a.part1.rar`) are not part of the stem either: strip
    // them repeatedly, bounded, until a non-archive tail or
    // a bare name remains. A single non-archive extension
    // (`a.txt`) still strips exactly once, as before.
    let mut stem = name;
    let mut stripped_archive = false;
    for _ in 0..6 {
        let lower = stem.to_ascii_lowercase();
        let mut next: Option<&str> = None;
        for ext in [
            ".tar.gz",
            ".tar.xz",
            ".tar.bz2",
            ".tar.zst",
            ".tar.zstd",
            ".tar.lz4",
            ".tar.br",
            ".tar.lzma",
            ".tar.z",
            ".tar.lzo",
            ".tar.7z",
            ".tgz",
            ".txz",
            ".tbz2",
            ".zip",
            ".7z",
            ".rar",
            ".tar",
            ".gz",
            ".xz",
            ".bz2",
            ".zst",
            ".zstd",
            ".lz4",
            ".br",
            ".lzma",
            ".lzo",
            ".iso",
            ".deb",
            ".rpm",
            ".cab",
            ".cpio",
        ] {
            if lower.ends_with(ext) && stem.len() > ext.len() {
                next = Some(&stem[..stem.len() - ext.len()]);
                stripped_archive = true;
                break;
            }
        }
        if next.is_none() {
            if let Some((head, tail)) = stem.rsplit_once('.') {
                if !head.is_empty()
                    && ((tail.len() >= 2 && tail.bytes().all(|b| b.is_ascii_digit()))
                        || tail.strip_prefix("part").is_some_and(|n| {
                            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                        }))
                {
                    next = Some(head);
                    stripped_archive = true;
                }
            }
        }
        match next {
            Some(head) if !head.is_empty() => stem = head,
            _ => break,
        }
    }
    if !stripped_archive {
        if let Some((head, _)) = stem.rsplit_once('.') {
            if !head.is_empty() {
                stem = head;
            }
        }
    }
    let stem = if stem.is_empty() { "archive" } else { stem };
    // Bound the result to one filename component (255 bytes
    // on ext4/NTFS/APFS): a 400-char display name otherwise
    // produced a name no filesystem would accept, and the
    // caller only learned at create_new time.
    let suffix = format!("-converted.{}", spec.format.extension());
    let budget = 255usize.saturating_sub(suffix.len());
    let mut stem = stem.to_string();
    while stem.len() > budget {
        stem.pop();
    }
    // No hidden/leading-space/option-shaped output names
    // either: a stem of dots/spaces (`.zip`, ` .zip`) is
    // not a name, and `-evil` reads as a flag to the next
    // tool that receives the converted path.
    let stem = stem
        .trim_start_matches(['.', ' ', '-', '+', '~', '#', '@'])
        .trim_end_matches(['.', ' ']);
    let stem = if stem.is_empty() { "archive" } else { stem };
    // A reserved first segment before an interior dot
    // (CON.foo) is still a device name on Windows even
    // with -converted appended after it.
    let first = stem.split('.').next().unwrap_or(stem);
    let stem_owned;
    let stem = if crate::analysis::windows_hostile_name(&format!("{first}.txt")) {
        stem_owned = format!("{first}-file{}", &stem[first.len()..]);
        stem_owned.as_str()
    } else {
        stem
    };
    // The reserved repair grows the stem; re-apply the
    // component budget so the result always fits.
    let mut stem = stem.to_string();
    while stem.len() > budget {
        stem.pop();
    }
    let stem = stem.trim_end_matches(['.', ' ']);
    let stem = if stem.is_empty() { "archive" } else { stem };
    format!("{stem}{suffix}")
}

impl ArchiveDoc {
    /// Whether this entry's encryption can actually be decrypted
    /// with a password (mirrors the read/extract gates).
    pub(crate) fn entry_decryptable(
        &self,
        pos: usize,
        entry: &EntryView,
        zip_kinds: Option<&[ZipEncryption]>,
    ) -> bool {
        if !entry.encryption.is_encrypted() {
            return false;
        }
        match self.format {
            ArchiveKind::Core(ArchiveFormat::SevenZip | ArchiveFormat::Rar) => entry.decryptable,
            ArchiveKind::Core(ArchiveFormat::Zip) => zip_kinds
                .and_then(|kinds| kinds.get(pos))
                .is_some_and(|kind| {
                    matches!(kind, ZipEncryption::Traditional | ZipEncryption::WinZipAes)
                }),
            _ => false,
        }
    }

    /// What a conversion to a plain archive silently drops
    /// for package/container formats: identity, maintainer
    /// scripts, signatures, unknown members, cabinet/LZ4
    /// stream shape. The converted bytes carry only payload
    /// entries, so the report must name the loss instead of
    /// presenting the output as the package in another
    /// container. Empty for formats with nothing to drop.
    pub(crate) fn conversion_warnings(&self, selected: &[usize]) -> Vec<String> {
        let mut warnings = Vec::new();
        match self.format {
            ArchiveKind::Deb => {
                // Unreadable package metadata is dropped
                // metadata too: name it instead of reading
                // as "nothing dropped".
                if crabby_core::deb::deb_info(&self.data).is_err() {
                    warnings.push(
                        "DEB package metadata is unreadable and is not carried into the converted archive"
                            .to_string(),
                    );
                }
                if let Ok(info) = crabby_core::deb::deb_info(&self.data) {
                    warnings.push(format!(
                        "DEB package metadata ({} {} ({}), control archive) is not carried into the converted archive",
                        info.package, info.version, info.architecture
                    ));
                    if !info.maintainer_scripts.is_empty() {
                        warnings.push(format!(
                            "maintainer scripts dropped (never executed): {}",
                            info.maintainer_scripts.join(", ")
                        ));
                    }
                    if !info.unverified_signatures.is_empty() {
                        warnings.push(format!(
                            "package signatures dropped (they were not verified): {}",
                            info.unverified_signatures.join(", ")
                        ));
                    }
                    if !info.unknown_members.is_empty() {
                        warnings.push(format!(
                            "unknown package members dropped: {}",
                            info.unknown_members.join(", ")
                        ));
                    }
                }
            }
            ArchiveKind::Rpm => {
                if crabby_core::rpm::rpm_info(&self.data).is_err() {
                    warnings.push(
                        "RPM package metadata is unreadable and is not carried into the converted archive"
                            .to_string(),
                    );
                }
                if let Ok(info) = crabby_core::rpm::rpm_info(&self.data) {
                    warnings.push(format!(
                        "RPM package metadata ({}) is not carried into the converted archive",
                        info.nevra()
                    ));
                    if !info.unverified_signatures.is_empty() {
                        warnings.push(format!(
                            "package signatures dropped (they were not verified): {}",
                            info.unverified_signatures.join(", ")
                        ));
                    }
                }
            }
            ArchiveKind::Cab => {
                warnings.push(
                    "cabinet folder structure is not carried into the converted archive"
                        .to_string(),
                );
                warnings.extend(shape_warnings(self.format, &self.data));
            }
            ArchiveKind::Lz4
            | ArchiveKind::Core(ArchiveFormat::Gzip)
            | ArchiveKind::Core(ArchiveFormat::Xz)
            | ArchiveKind::Core(ArchiveFormat::Bzip2)
            | ArchiveKind::Core(ArchiveFormat::Zstd) => {
                warnings.extend(shape_warnings(self.format, &self.data));
            }
            ArchiveKind::Core(ArchiveFormat::Zip) => {
                // ZIP metadata conversion drops must be named
                // like package metadata is: archive comment,
                // per-entry comments, executable bits.
                if let Some(zip) = &self.probe.zip {
                    if zip.comment_len > 0 {
                        warnings.push(
                            "ZIP archive comment is not carried into the converted archive"
                                .to_string(),
                        );
                    }
                }
                if list_zip(&self.data).is_err() {
                    warnings.push(
                        "ZIP central directory is unreadable; per-entry metadata loss cannot be judged"
                            .to_string(),
                    );
                }
                if let Ok(listed) = list_zip(&self.data) {
                    // Per-entry warnings describe the
                    // selection carried, not entries left
                    // behind.
                    let executable = selected
                        .iter()
                        .filter_map(|&i| listed.get(i))
                        .filter(|e| !e.is_dir && (e.external_attrs >> 16) & 0o111 != 0)
                        .count();
                    if executable > 0 {
                        warnings.push(format!(
                            "executable permission bits on {executable} entr{} are not carried into the converted archive",
                            if executable == 1 { "y" } else { "ies" }
                        ));
                    }
                    // Private/setuid stored modes widen to
                    // the writer default exactly as they do
                    // on extraction: name the loss.
                    let private_mode = selected
                        .iter()
                        .filter_map(|&i| listed.get(i))
                        .filter(|e| {
                            let mode = e.external_attrs >> 16;
                            !e.is_dir && mode != 0 && (mode & 0o6000 != 0 || mode & 0o044 != 0o044)
                        })
                        .count();
                    if private_mode > 0 {
                        warnings.push(format!(
                            "private/setuid stored mode permission bits on {private_mode} entr{} are not carried into the converted archive",
                            if private_mode == 1 { "y" } else { "ies" }
                        ));
                    }
                }
                let commented = zip_entry_comment_count(&self.data, selected);
                if commented > 0 {
                    warnings.push(format!(
                        "per-entry ZIP comments on {commented} entr{} are not carried into the converted archive",
                        if commented == 1 { "y" } else { "ies" }
                    ));
                }
            }
            _ => {}
        }
        // Executable bits on non-ZIP sources (tar mode in
        // entry detail) drop silently unless named, exactly
        // as ZIP exec bits are named above.
        if self.format != ArchiveKind::Core(ArchiveFormat::Zip) {
            let executable = selected
                .iter()
                .filter_map(|&i| self.entries.get(i))
                .filter(|e| !e.is_dir)
                .filter(|e| {
                    // Detail is listing-controlled: case/
                    // punctuation spellings of the mode
                    // claim must not hide the warning.
                    let detail = e.detail.trim();
                    let rest = detail
                        .get(..4)
                        .filter(|head| head.eq_ignore_ascii_case("mode"))
                        .map(|_| detail[4..].trim_start_matches([' ', ':', '=']));
                    rest.and_then(|rest| rest.split_whitespace().next())
                        .filter(|mode| {
                            !mode.is_empty() && mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
                        })
                        .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                        .is_some_and(|mode| mode & 0o111 != 0)
                })
                .count();
            if executable > 0 {
                warnings.push(format!(
                    "executable permission bits on {executable} entr{} are not carried into the converted archive",
                    if executable == 1 { "y" } else { "ies" }
                ));
            }
        }
        warnings.iter().map(|w| sanitize_metadata_line(w)).collect()
    }

    /// Listing-only convert preflight for `indices` (`None` =
    /// every entry). Never decodes, never writes.
    /// Whether this entry's stored method can actually be
    /// decoded here, for convert/edit plan honesty: the
    /// ZIP-only gate let RAR unknown-method and 7z BCJ
    /// entries plan Ready and fail mid-convert.
    /// Actual compression method from the WinZip AES
    /// extra of central record `index`, by a bounded
    /// directory walk. `None` when it cannot be read.
    pub(crate) fn zip_aes_actual_method(&self, index: usize) -> Option<u16> {
        let probe = crate::probe::probe_zip(&self.data)?;
        let mut pos = usize::try_from(probe.central_dir_offset).ok()?;
        for i in 0..=index {
            if self.data.get(pos..pos + 4)? != b"PK\x01\x02" {
                return None;
            }
            let name_len =
                u16::from_le_bytes(self.data.get(pos + 28..pos + 30)?.try_into().ok()?) as usize;
            let extra_len =
                u16::from_le_bytes(self.data.get(pos + 30..pos + 32)?.try_into().ok()?) as usize;
            let comment_len =
                u16::from_le_bytes(self.data.get(pos + 32..pos + 34)?.try_into().ok()?) as usize;
            if i == index {
                let extra = self
                    .data
                    .get(pos + 46 + name_len..pos + 46 + name_len + extra_len)?;
                let mut at = 0usize;
                while at + 4 <= extra.len() {
                    let tag = u16::from_le_bytes(extra[at..at + 2].try_into().ok()?);
                    let len = u16::from_le_bytes(extra[at + 2..at + 4].try_into().ok()?) as usize;
                    let body = extra.get(at + 4..at + 4 + len)?;
                    if tag == 0x9901 && body.len() == 7 {
                        return Some(u16::from_le_bytes(body[5..7].try_into().ok()?));
                    }
                    at += 4 + len;
                }
                return None;
            }
            pos += 46 + name_len + extra_len + comment_len;
        }
        None
    }

    pub(crate) fn entry_method_readable(&self, entry: &EntryView) -> bool {
        if entry.is_dir {
            return true;
        }
        let detail = entry.detail.to_ascii_lowercase();
        if detail.contains("lists only") || detail.contains("list only") {
            return false;
        }
        match self.format {
            ArchiveKind::Core(ArchiveFormat::Zip) => {
                if entry.method == "AES" {
                    // The label alone is not readable: the
                    // AES extra's actual method must be one
                    // this app decodes (stored/deflate).
                    self.zip_aes_actual_method(entry.index)
                        .is_none_or(|actual| matches!(actual, 0 | 8))
                } else {
                    matches!(entry.method.as_str(), "Stored" | "Deflate")
                }
            }
            ArchiveKind::Core(ArchiveFormat::SevenZip) => entry.method.split('+').all(|coder| {
                matches!(
                    coder,
                    "Copy" | "LZMA" | "LZMA2" | "Deflate" | "bzip2" | "Delta" | "AES-256"
                )
            }),
            // Allowlist, not denylist: empty/lowercase/
            // unknown spellings are not readable methods
            // any surface may plan around. Labels are the
            // exact ones rar_entry_views/cab listing emit.
            ArchiveKind::Core(ArchiveFormat::Rar) => matches!(
                entry.method.as_str(),
                "Stored" | "RAR fastest" | "RAR fast" | "RAR normal" | "RAR good" | "RAR best"
            ),
            ArchiveKind::Cab => matches!(entry.method.as_str(), "stored" | "MSZIP"),
            // Every other format's entries carry one exact
            // label the listing builder emits; an unknown
            // or misspelled label is not a readable method
            // (Deb "tar (unknown)"/"tar (bzip2)" payloads do
            // not decode here at all).
            ArchiveKind::Deb => matches!(
                entry.method.as_str(),
                "tar (none)" | "tar (gzip)" | "tar (xz)" | "tar (lzma)" | "tar (zstd)"
            ),
            ArchiveKind::Rpm => entry.method == "cpio (rpm payload)",
            ArchiveKind::Lz4 => entry.method == "LZ4",
            ArchiveKind::Core(ArchiveFormat::Tar) => entry.method == "TAR",
            ArchiveKind::Core(ArchiveFormat::Gzip) => entry.method == "gzip",
            ArchiveKind::Core(ArchiveFormat::Xz) => entry.method == "xz",
            ArchiveKind::Core(ArchiveFormat::Bzip2) => entry.method == "bzip2",
            ArchiveKind::Core(ArchiveFormat::Zstd) => entry.method == "zstd",
            ArchiveKind::Core(ArchiveFormat::Ar | ArchiveFormat::Cpio | ArchiveFormat::Iso) => {
                entry.method == "Stored"
            }
        }
    }

    pub fn convert_plan(&self, indices: Option<&[usize]>) -> ConvertPlan {
        let mut plan = ConvertPlan::default();
        if self.probe.needs_other_volumes() {
            plan.problems.push(
                "split/multi-disk archive: open the first volume with all volumes present".into(),
            );
            return plan;
        }
        if indices.is_some_and(|idxs| idxs.len() > MAX_LISTED_ENTRIES) {
            // A selection cannot name more distinct entries
            // than a listing can hold; refuse the flood
            // before sorting/hashing millions of indices.
            plan.problems.push(format!(
                "too many indices selected (cap {MAX_LISTED_ENTRIES}); split the conversion"
            ));
            return plan;
        }
        // Archive order, duplicates dropped: the plan's
        // indices are documented that way, and caller order
        // silently reordered the converted archive.
        let mut wanted: Vec<usize> = match indices {
            Some(idxs) => idxs.to_vec(),
            None => (0..self.entries.len()).collect(),
        };
        wanted.sort_unstable();
        wanted.dedup();
        let mut seen: HashSet<usize> = HashSet::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let zip_kinds = self.zip_encryptions();
        let mut shells: Vec<CreateItem> = Vec::new();
        // Per-entry bomb budget, mirroring extraction exactly:
        // without it a >100:1 entry laundered by a large stored
        // neighbour passed the whole-archive ratio below, the
        // plan said ready, and convert then failed mid-decode
        // in read_entry. Plan and writer must never disagree.
        let mut budget = ExtractionBudget::default();
        let mut budget_problem: Option<String> = None;
        let mut invalid_indices = 0usize;
        for index in wanted {
            if !seen.insert(index) {
                continue;
            }
            let Some(entry) = self.entries.get(index) else {
                // Cap retained problems during the walk: a
                // flood of invalid indices materialized one
                // formatted string each before cap_problems.
                invalid_indices += 1;
                if invalid_indices <= 64 {
                    plan.problems.push(format!("no entry with index {index}"));
                }
                continue;
            };
            // Duplicate directory entries (routine in tar)
            // dedupe like extraction, instead of convert
            // refusing a shape extract accepts. Payload/link
            // dirs are judged below, never deduped away.
            if entry.is_dir
                && !entry.is_refused_kind()
                && !entry.dir_carries_payload()
                && !seen_dirs.insert(crate::analysis::destination_key(&entry.name))
            {
                continue;
            }
            plan.indices.push(index);
            if entry.is_dir {
                plan.directories += 1;
            } else if !entry.is_refused_kind() {
                // Refused kinds carry no bytes over; their
                // declared sizes are not convert bytes.
                plan.files += 1;
                plan.total_unpacked = plan.total_unpacked.saturating_add(entry.size);
            }
            if entry.is_link || entry.link_kind.is_some() || entry.link_target.is_some() {
                plan.problems.push(format!(
                    "{}; links are never carried into a new archive",
                    link_refusal(entry)
                ));
            }
            if entry.split && self.volume_count <= 1 {
                // A split entry in a doc holding no complete
                // set is a fragment: health counts it, so
                // convert must not plan it ready.
                plan.problems.push(format!(
                    "{} is split across volumes this archive does not hold",
                    entry.name
                ));
            }
            if let Some(kind) = entry.special {
                plan.problems.push(format!(
                    "{} is a {kind} entry; special files are never carried into a new archive",
                    entry.name
                ));
            }
            if entry.dir_carries_payload() {
                plan.problems.push(format!(
                    "{} is a directory entry carrying payload bytes conversion would drop",
                    entry.name
                ));
            }
            if !self.entry_method_readable(entry) {
                plan.problems.push(format!(
                    "{} uses compression method {} which cannot be read here",
                    entry.name, entry.method
                ));
            }
            match &entry.encryption {
                // Encrypted empty directory: no data to
                // decrypt, never counted as decrypted.
                Encryption::Yes if entry.is_dir => {}
                Encryption::Yes => {
                    plan.encrypted += 1;
                    if !self.entry_decryptable(index, entry, zip_kinds.as_deref()) {
                        plan.problems.push(format!(
                            "{} is password-protected with encryption that cannot be decrypted here",
                            entry.name
                        ));
                    }
                }
                // Unknown-encryption empty directory: no
                // data whose protection could be stripped,
                // agreeing with read/extract/preview.
                Encryption::Unknown(_) if entry.is_dir => {}
                Encryption::Unknown(why) => {
                    plan.problems.push(format!(
                        "{}: encryption state unknown ({why}); refusing to guess",
                        entry.name
                    ));
                }
                Encryption::No => {}
            }
            if budget_problem.is_none() && !entry.is_refused_kind() {
                if let Err(e) =
                    budget.check_entry(if entry.is_dir { 0 } else { entry.size }, entry.packed_size)
                {
                    budget_problem = Some(e.to_string());
                }
            }
            shells.push(CreateItem {
                archive_name: entry.name.clone(),
                data: Vec::new(),
                is_dir: entry.is_dir,
                modified_unix: entry.modified_unix,
            });
        }
        if invalid_indices > 64 {
            plan.problems.push(format!(
                "... and {} more invalid indices (truncated)",
                invalid_indices - 64
            ));
        }
        if plan.indices.is_empty() && plan.problems.is_empty() {
            plan.problems.push("nothing selected to convert".into());
        }
        if let Some(problem) = budget_problem {
            plan.problems.push(problem);
        }
        if plan.indices.len() > MAX_CREATE_ITEMS {
            plan.problems.push(format!(
                "more than {MAX_CREATE_ITEMS} entries selected for one archive"
            ));
        }
        if self.effective_archive_size() > 0 {
            // Same whole-archive bomb ratio as extraction, so a
            // solid-archive bomb cannot be laundered through
            // convert (which decodes every entry into memory).
            if let Err(e) = ExtractionBudget::default()
                .check_archive_ratio(plan.total_unpacked, self.effective_archive_size())
            {
                plan.problems.push(e.to_string());
            }
        }
        if plan.total_unpacked > MAX_CREATE_BYTES {
            plan.problems.push(format!(
                "selection unpacks to {}, over the {} in-memory convert cap",
                format_size(plan.total_unpacked),
                format_size(MAX_CREATE_BYTES)
            ));
        }
        // Same name rules as create: unsafe, duplicate,
        // case-colliding, Windows-hostile, file-is-parent names
        // refuse the whole conversion by name.
        if !shells.is_empty() {
            for problem in preflight_create(&shells).problems {
                plan.problems.push(problem.to_string());
            }
        }
        cap_problems(&mut plan.problems);
        plan
    }

    /// Convert the selected entries (`None` = all) into a new
    /// archive of `spec`'s format, in memory. Every entry is
    /// decode-verified (CRC + listed size, via
    /// [`ArchiveDoc::read_entry_with_password`]) before the new
    /// archive is built, and the built bytes are reopened and
    /// integrity-tested before success is reported. Entry
    /// names, directory entries, and modification times carry
    /// over; permissions, ownership, comments, and encryption
    /// do not (the output is never encrypted). TAR.GZ at Store
    /// level emits a real gzip member with stored DEFLATE
    /// blocks, exactly like `create_archive`.
    pub fn convert(
        &self,
        indices: Option<&[usize]>,
        spec: CreateSpec,
    ) -> Result<(Vec<u8>, ConvertReport)> {
        self.convert_with_password(indices, spec, None)
    }

    /// [`ArchiveDoc::convert`] with a password for decryptable
    /// encrypted entries. Without one, encrypted entries refuse
    /// as password-required (the GUI prompts on that signal).
    pub fn convert_with_password(
        &self,
        indices: Option<&[usize]>,
        spec: CreateSpec,
        password: Option<&[u8]>,
    ) -> Result<(Vec<u8>, ConvertReport)> {
        let plan = self.convert_plan(indices);
        if !plan.is_ready() {
            return Err(ArchiveError::UnsafePath(format!(
                "cannot convert: {}",
                plan.problems.join("; ")
            )));
        }
        let mut items: Vec<CreateItem> = Vec::with_capacity(plan.indices.len());
        let mut cache = PayloadCache::default();
        for &index in &plan.indices {
            let entry = &self.entries[index];
            let data = if entry.is_dir {
                // Verify the directory really carries no
                // payload: a forged size=0 on a payload dir
                // silently dropped its bytes here.
                let carried = self.read_entry_cached(index, password, &mut cache)?;
                if !carried.is_empty() {
                    return Err(ArchiveError::Invalid(
                        "directory entry carries data; conversion would drop it",
                    ));
                }
                Vec::new()
            } else {
                self.read_entry_cached(index, password, &mut cache)?
            };
            items.push(CreateItem {
                archive_name: entry.name.clone(),
                data,
                is_dir: entry.is_dir,
                modified_unix: entry.modified_unix,
            });
        }
        let bytes = create_archive(spec, &items)?;
        // Verify before reporting: reopen the exact bytes and
        // decode-check every entry in them.
        let reopened = ArchiveDoc::open_bytes(
            format!("converted.{}", spec.format.extension()),
            bytes.clone(),
        )
        .map_err(|_| ArchiveError::Invalid("converted archive does not reopen"))?;
        if !verify_reopened(&reopened, &items, plan.total_unpacked) {
            return Err(ArchiveError::Invalid(
                "converted archive failed reopen verification",
            ));
        }
        let report = ConvertReport {
            files: plan.files,
            directories: plan.directories,
            bytes_in: plan.total_unpacked,
            bytes_out: bytes.len() as u64,
            encrypted_decrypted: plan.encrypted,
            verified_entries: reopened.entries.len(),
            warnings: {
                let mut warnings = self.conversion_warnings(&plan.indices);
                warnings.extend(mtime_clamp_warnings(&items, &reopened));
                warnings
            },
        };
        Ok((bytes, report))
    }

    /// Convert and write the result to `out`, which must not
    /// exist yet and must not be this archive's own path: a
    /// conversion never overwrites anything, least of all its
    /// source. A failed write removes the partial file.
    pub fn convert_to_file(
        &self,
        indices: Option<&[usize]>,
        spec: CreateSpec,
        out: &Path,
        password: Option<&[u8]>,
    ) -> Result<ConvertReport> {
        if let Some(source) = &self.path {
            let same = source == out
                || (source.canonicalize().ok().is_some()
                    && source.canonicalize().ok() == out.canonicalize().ok());
            if same {
                return Err(ArchiveError::Invalid(
                    "converted archive would overwrite its own source",
                ));
            }
        }
        let (bytes, report) = self.convert_with_password(indices, spec, password)?;
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)?;
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(out);
            return Err(e.into());
        }
        Ok(report)
    }
}

// ---------- persisted preferences ----------

/// App preferences persisted between runs: create format/level,
/// listing sort, extract overwrite mode, and recent archives
/// (most recent first, capped). Passwords are never persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivePrefs {
    pub spec: CreateSpec,
    pub sort: SortKey,
    pub overwrite: Overwrite,
    pub recent: Vec<PathBuf>,
    /// `key=value` lines this build does not understand (a newer
    /// build's settings), preserved verbatim across a save so a
    /// downgrade does not silently delete them. Bounded by
    /// [`MAX_PRESERVED_PREF_LINES`] and the prefs byte cap.
    pub unknown_lines: Vec<String>,
    /// The on-disk file existed but could not be loaded strictly
    /// (corrupt known line, oversized, invalid UTF-8, unreadable).
    /// Defaults are in effect and saving is refused, so a corrupt
    /// file is never clobbered by defaults (no-clobber).
    pub load_failed: bool,
}

impl Default for ArchivePrefs {
    fn default() -> Self {
        Self {
            spec: CreateSpec::default(),
            sort: SortKey::ArchiveOrder,
            overwrite: Overwrite::Skip,
            recent: Vec::new(),
            unknown_lines: Vec::new(),
            load_failed: false,
        }
    }
}

pub const MAX_RECENT_ARCHIVES: usize = 10;
/// Cap on preserved unknown (future-build) prefs lines.
pub const MAX_PRESERVED_PREF_LINES: usize = 64;

/// Path identity for recent dedupe: `.` components and
/// repeated separators are spelling noise, not a second
/// recent (`/tmp/./a.zip` is `/tmp/a.zip`).
fn normalized_path_key(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    // Lexical identity: `a/../a` names the same recent
    // as `a` (recents are absolute, so folding parent
    // components cannot escape the root).
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

impl ArchivePrefs {
    /// Record an opened archive at the front of the recent list
    /// (deduplicated, capped).
    pub fn note_opened(&mut self, path: &Path) {
        // Only recordable paths: absolute, bounded, and
        // free of control/invisible-format characters, so
        // the next serialize/load round-trip cannot drop
        // or repaint it. Relative paths depend on the
        // launch directory and are not recents.
        let Some(text) = path.to_str() else { return };
        if !path.is_absolute()
            || text.len() > 4096
            || text.trim() != text
            || text
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return;
        }
        let key = normalized_path_key(path);
        // Dedupe by the destination fold the strict parser
        // judges: `/tmp/A.zip` then `/tmp/a.zip` must not
        // serialize into a file the next load refuses.
        let fold = crate::analysis::destination_fold(key.to_string_lossy().trim_start_matches('/'));
        self.recent.retain(|p| {
            normalized_path_key(p) != key
                && crate::analysis::destination_fold(
                    normalized_path_key(p)
                        .to_string_lossy()
                        .trim_start_matches('/'),
                ) != fold
        });
        // Store the normalized spelling the dedupe judged,
        // not parent/duplicate-separator noise.
        self.recent.insert(0, key);
        self.recent.truncate(MAX_RECENT_ARCHIVES);
    }
}

/// Strict `key=value` parse (Leap-5 persistence pattern): a
/// known key with an invalid value, a duplicate scalar key, a
/// line without `=`, a control character, or an over-cap unknown
/// section makes the whole load fail (`load_failed`, defaults in
/// effect, save refused) instead of silently applying a prefix
/// and later clobbering the file. Unknown `key=value` lines are
/// a newer build's settings: preserved verbatim in
/// `unknown_lines`, bounded, and re-emitted on save.
/// Canonical prefs key: starts with a letter, ends
/// alphanumeric, interior `[A-Za-z0-9_.-]`, and not a
/// case-variant of a known key (a future build's key
/// must not shadow `format`/`recent`/… under another
/// case for case-insensitive readers).
fn valid_prefs_key(key: &str) -> bool {
    !key.is_empty()
        && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && key
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !key
            .as_bytes()
            .windows(2)
            .any(|w| matches!(w[0], b'_' | b'-' | b'.') && matches!(w[1], b'_' | b'-' | b'.'))
        && !(matches!(
            key.to_ascii_lowercase().as_str(),
            "format" | "level" | "sort" | "overwrite" | "recent"
        ) && !matches!(key, "format" | "level" | "sort" | "overwrite" | "recent"))
}

pub fn parse_archive_prefs(text: &str) -> ArchivePrefs {
    let failed = || ArchivePrefs {
        load_failed: true,
        ..ArchivePrefs::default()
    };
    if text.len() as u64 > MAX_PREFS_BYTES || text.contains('\0') || text.contains('\r') {
        // CRLF is never emitted by the serializer; accepting
        // it silently rewrote the file on the next save.
        return failed();
    }
    // A UTF-8 BOM (Windows editor) is not corruption.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Canonical form only: a missing final newline is a
    // shape a save would silently rewrite (empty text is
    // the no-prefs-yet spelling and stays allowed).
    if !text.is_empty() && !text.ends_with('\n') {
        return failed();
    }
    let mut prefs = ArchivePrefs::default();
    let mut seen_scalars: Vec<&'static str> = Vec::new();
    let mut seen_header = false;
    // Canonical order only: header, format, level, sort,
    // overwrite, recents, unknown lines — the order the
    // serializer emits. Any other order would be silently
    // rewritten on the next save.
    let mut last_rank = 0u8;
    let mut seen_any_line = false;
    for raw in text.lines() {
        let line = raw;
        // Exact grammar, no trim/repair: surrounding
        // whitespace or whitespace around `=` is a corrupt
        // line, not noise to discard (the serializer never
        // emits it, so accepting it silently rewrote the
        // file on the next save). Control/invisible-format
        // characters fail even inside comments.
        if line
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        {
            return failed();
        }
        if line.is_empty() {
            // Blank lines are dropped on save; fail closed
            // like comments instead of rewriting silently.
            return failed();
        }
        if line.starts_with('#') {
            // Only the serializer's own header comment is
            // canonical, once; any other comment (or a
            // duplicate header) would be dropped silently
            // on the next save.
            if line == "# Crabby Archive preferences" && !seen_header && !seen_any_line {
                seen_header = true;
                continue;
            }
            return failed();
        }
        seen_any_line = true;
        if line.trim() != line {
            return failed();
        }
        let Some((key, value)) = line.split_once('=') else {
            return failed();
        };
        if key.trim() != key || value.trim() != value {
            return failed();
        }
        if !valid_prefs_key(key) {
            return failed();
        }
        // Scalar settings keep the serializer's relative
        // order; recents and unknown future lines stay
        // leniently placed (pinned by the round-trip test:
        // a future line before recents is preserved).
        let rank = match key {
            "format" => 1,
            "level" => 2,
            "sort" => 3,
            "overwrite" => 4,
            _ => 0,
        };
        if rank != 0 {
            if rank < last_rank {
                return failed();
            }
            last_rank = rank;
        }
        let static_key: &'static str = match key {
            "format" => "format",
            "level" => "level",
            "sort" => "sort",
            "overwrite" => "overwrite",
            _ => "",
        };
        let scalar = |seen: &mut Vec<&'static str>| -> bool {
            if seen.contains(&static_key) {
                false
            } else {
                seen.push(static_key);
                true
            }
        };
        match (key, value) {
            ("format", v) => {
                if !scalar(&mut seen_scalars) {
                    return failed();
                }
                prefs.spec.format = match v {
                    "zip" => CreateFormat::Zip,
                    "tar" => CreateFormat::Tar,
                    "tar.gz" => CreateFormat::TarGz,
                    "tar.xz" => CreateFormat::TarXz,
                    "tar.bz2" => CreateFormat::TarBz2,
                    "7z" => CreateFormat::SevenZip,
                    _ => return failed(),
                };
            }
            ("level", v) => {
                if !scalar(&mut seen_scalars) {
                    return failed();
                }
                prefs.spec.level = match v {
                    "store" => CompressionLevel::Store,
                    "fast" => CompressionLevel::Fast,
                    "normal" => CompressionLevel::Normal,
                    "maximum" => CompressionLevel::Maximum,
                    _ => return failed(),
                };
            }
            ("sort", v) => {
                if !scalar(&mut seen_scalars) {
                    return failed();
                }
                prefs.sort = match v {
                    "archive" => SortKey::ArchiveOrder,
                    "name" => SortKey::Name,
                    "size-desc" => SortKey::SizeDesc,
                    "size-asc" => SortKey::SizeAsc,
                    "modified" => SortKey::ModifiedDesc,
                    _ => return failed(),
                };
            }
            ("overwrite", v) => {
                if !scalar(&mut seen_scalars) {
                    return failed();
                }
                prefs.overwrite = match v {
                    "fail" => Overwrite::Fail,
                    "skip" => Overwrite::Skip,
                    "replace" => Overwrite::Replace,
                    _ => return failed(),
                };
            }
            ("recent", path) => {
                if path.is_empty()
                    || path.len() > 4096
                    || !Path::new(path).is_absolute()
                    || prefs.recent.len() >= MAX_RECENT_ARCHIVES
                    || prefs.recent.iter().any(|p| {
                        normalized_path_key(p) == normalized_path_key(Path::new(path))
                            || crate::analysis::destination_fold(
                                normalized_path_key(p)
                                    .to_string_lossy()
                                    .trim_start_matches('/'),
                            ) == crate::analysis::destination_fold(
                                normalized_path_key(Path::new(path))
                                    .to_string_lossy()
                                    .trim_start_matches('/'),
                            )
                    })
                {
                    // Over-cap/duplicate recents fail closed like
                    // every other strict violation, instead of
                    // silently dropping the tail on next save.
                    return failed();
                }
                prefs.recent.push(normalized_path_key(Path::new(path)));
            }
            _ => {
                // Duplicate unknown keys are as ambiguous
                // as duplicate scalars: two values for one
                // future setting must fail closed, not be
                // preserved for a later build to split on.
                if value.is_empty()
                    || prefs.unknown_lines.len() >= MAX_PRESERVED_PREF_LINES
                    || prefs.unknown_lines.iter().any(|l| {
                        // Separator variants (`future.key` /
                        // `future-key` / `future_key`) name one
                        // future setting to readers that fold
                        // separators; duplicates fail closed.
                        l.split_once('=').is_some_and(|(k, _)| {
                            let fold = |k: &str| {
                                k.to_ascii_lowercase()
                                    .chars()
                                    .map(|c| if matches!(c, '-' | '_' | '.') { '-' } else { c })
                                    .collect::<String>()
                            };
                            fold(k) == fold(key)
                        })
                    })
                {
                    return failed();
                }
                prefs.unknown_lines.push(line.to_string());
            }
        }
    }
    // The canonical re-serialization adds a header the
    // input may not carry; a near-cap file whose preserved
    // lines/recents no longer fit would silently lose
    // them on the next save. Fail closed instead.
    let serialized = serialize_archive_prefs(&prefs);
    if serialized.len() as u64 > MAX_PREFS_BYTES
        || prefs
            .unknown_lines
            .iter()
            .any(|line| !serialized.lines().any(|l| l == line))
        || prefs
            .recent
            .iter()
            .filter(|path| path.to_str().is_some())
            .count()
            != serialized
                .lines()
                .filter(|l| l.starts_with("recent="))
                .count()
    {
        return failed();
    }
    prefs
}

pub fn serialize_archive_prefs(prefs: &ArchivePrefs) -> String {
    let format = match prefs.spec.format {
        CreateFormat::Zip => "zip",
        CreateFormat::Tar => "tar",
        CreateFormat::TarGz => "tar.gz",
        CreateFormat::TarXz => "tar.xz",
        CreateFormat::TarBz2 => "tar.bz2",
        CreateFormat::SevenZip => "7z",
    };
    let level = match prefs.spec.level {
        CompressionLevel::Store => "store",
        CompressionLevel::Fast => "fast",
        CompressionLevel::Normal => "normal",
        CompressionLevel::Maximum => "maximum",
    };
    let sort = match prefs.sort {
        SortKey::ArchiveOrder => "archive",
        SortKey::Name => "name",
        SortKey::SizeDesc => "size-desc",
        SortKey::SizeAsc => "size-asc",
        SortKey::ModifiedDesc => "modified",
    };
    let overwrite = match prefs.overwrite {
        Overwrite::Fail => "fail",
        Overwrite::Skip => "skip",
        Overwrite::Replace => "replace",
    };
    let mut out = format!(
        "# Crabby Archive preferences\nformat={format}\nlevel={level}\nsort={sort}\noverwrite={overwrite}\n"
    );
    let mut written_recents: Vec<String> = Vec::new();
    for path in prefs.recent.iter() {
        if written_recents.len() >= MAX_RECENT_ARCHIVES {
            break;
        }
        // Non-UTF-8 paths are skipped, never lossy-mangled
        // into a different recent on reload.
        let Some(_text) = path.to_str() else {
            continue;
        };
        // Emit the normalized spelling, never parent or
        // duplicate-separator noise a forged struct holds.
        let normalized = normalized_path_key(path);
        let Some(normalized_text) = normalized.to_str() else {
            continue;
        };
        let text = std::borrow::Cow::Borrowed(normalized_text);
        // A path the strict parser would reject, trim, or
        // call a duplicate must not be written: it would
        // poison the next load (fields are public, so the
        // serializer re-validates everything it emits).
        if !text.is_empty()
            && text.len() <= 4096
            && path.is_absolute()
            && text.trim() == text
            && !text
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            && !written_recents.iter().any(|w| {
                normalized_path_key(Path::new(w)) == normalized_path_key(path)
                    || crate::analysis::destination_fold(w.trim_start_matches('/'))
                        == crate::analysis::destination_fold(text.trim_start_matches('/'))
            })
            && (out.len() + text.len() + 8) as u64 <= MAX_PREFS_BYTES
        {
            written_recents.push(text.clone().into_owned());
            out.push_str(&format!("recent={text}\n"));
        }
    }
    // Preserved future-build lines, verbatim. Parse guarantees
    // they are single-line key=value with an unknown key, so they
    // can never masquerade as a known setting on re-load.
    let mut written_unknown_keys: Vec<String> = Vec::new();
    for line in prefs.unknown_lines.iter() {
        if written_unknown_keys.len() >= MAX_PRESERVED_PREF_LINES {
            break;
        }
        // Fields are public, so re-validate at serialize time:
        // an unknown line must never masquerade as a known
        // setting or carry control bytes into the file.
        let known = line.split_once('=').is_some_and(|(k, _)| {
            matches!(
                k.trim(),
                "format" | "level" | "sort" | "overwrite" | "recent"
            )
        });
        let key_ok = line.split_once('=').is_some_and(|(k, v)| {
            k.trim() == k && v.trim() == v && !v.is_empty() && valid_prefs_key(k)
        });
        let unknown_key = line
            .split_once('=')
            .map(|(k, _)| k.to_string())
            .unwrap_or_default();
        // Never emit past the prefs byte cap or a duplicate
        // unknown key: either poisons the next strict load,
        // and the serializer re-validates forged structs.
        if !known
            && key_ok
            && line.trim() == line
            && !line
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            && !written_unknown_keys.iter().any(|k| {
                // Separator variants name one future setting
                // to the strict parser; emitting both would
                // poison the next load.
                let fold = |k: &str| {
                    k.to_ascii_lowercase()
                        .chars()
                        .map(|c| if matches!(c, '-' | '_' | '.') { '-' } else { c })
                        .collect::<String>()
                };
                fold(k) == fold(&unknown_key)
            })
            && (out.len() + line.len() + 1) as u64 <= MAX_PREFS_BYTES
        {
            written_unknown_keys.push(unknown_key);
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Prefs location: `$CRABBY_ARCHIVE_PREFS` override (empty
/// disables persistence), else `$XDG_CONFIG_HOME/crabby/
/// archive.conf`, else `~/.config/crabby/archive.conf`.
pub fn archive_prefs_path_from_env(get: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    // Exact values, no trim/repair: a whitespace-padded
    // override disables persistence rather than naming a
    // path with spaces, and relative XDG/HOME values are
    // ignored (the XDG spec says relative paths are
    // invalid) instead of depending on the launch cwd.
    let usable = |v: &String| {
        !v.is_empty()
            && v.trim() == v.as_str()
            && !v.chars().any(|c| c.is_control() || is_invisible_format(c))
    };
    if let Some(v) = get("CRABBY_ARCHIVE_PREFS") {
        // Relative override is cwd-dependent persistence,
        // like relative XDG/HOME: refuse it the same way.
        return (usable(&v) && Path::new(&v).is_absolute()).then(|| PathBuf::from(v));
    }
    if let Some(config) = get("XDG_CONFIG_HOME").filter(|v| usable(v) && Path::new(v).is_absolute())
    {
        return Some(PathBuf::from(config).join("crabby/archive.conf"));
    }
    get("HOME")
        .filter(|v| usable(v) && Path::new(v).is_absolute())
        .map(|home| PathBuf::from(home).join(".config/crabby/archive.conf"))
}

fn load_prefs_from(path: &Path) -> ArchivePrefs {
    use std::io::Read;
    // Bounded, all-or-nothing. A missing file is a fresh start
    // (defaults, save allowed); anything present but unreadable,
    // oversized, non-UTF-8, or strictly invalid is load_failed
    // (defaults, save refused) so it is never clobbered.
    let failed = || ArchivePrefs {
        load_failed: true,
        ..ArchivePrefs::default()
    };
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PREFS_BYTES {
                return failed();
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ArchivePrefs::default(),
        Err(_) => return failed(),
    }
    let mut buf = Vec::new();
    let read_ok = open_regular_file(path)
        .and_then(|f| f.take(MAX_PREFS_BYTES + 1).read_to_end(&mut buf))
        .is_ok();
    if !read_ok || buf.len() as u64 > MAX_PREFS_BYTES {
        return failed();
    }
    match String::from_utf8(buf) {
        Ok(text) => parse_archive_prefs(&text),
        Err(_) => failed(),
    }
}

/// Atomic private prefs write: refuse a symlink at the prefs
/// path, refuse to clobber an existing file that no longer loads
/// strictly (corrupt/oversized/non-UTF-8 — it may have been
/// replaced since our load), refuse an over-cap payload, else
/// temp create_new 0600 (Unix) + fsync + rename + dir fsync.
fn write_prefs_atomic_to(path: &Path, text: &str) -> bool {
    use std::io::Write;
    if text.len() as u64 > MAX_PREFS_BYTES {
        return false;
    }
    if fs::symlink_metadata(path).is_ok() && load_prefs_from(path).load_failed {
        return false;
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.conf".into());
    for n in 0..16u32 {
        let tmp = dir.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let ok = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all())
                    .is_ok();
                drop(file);
                if ok && fs::rename(&tmp, path).is_ok() {
                    #[cfg(unix)]
                    if let Ok(d) = fs::File::open(&dir) {
                        let _ = d.sync_all();
                    }
                    return true;
                }
                let _ = fs::remove_file(&tmp);
                return false;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

pub fn load_archive_prefs() -> ArchivePrefs {
    archive_prefs_path_from_env(|k| std::env::var(k).ok())
        .map(|path| load_prefs_from(&path))
        .unwrap_or_default()
}

/// Best-effort save; failure (read-only config dir) is not an
/// app error and is reported only by the `false` return.
pub fn save_archive_prefs(prefs: &ArchivePrefs) -> bool {
    if prefs.load_failed {
        return false;
    }
    let Some(path) = archive_prefs_path_from_env(|k| std::env::var(k).ok()) else {
        return false;
    };
    write_prefs_atomic_to(&path, &serialize_archive_prefs(prefs))
}

// ---------- drag-and-drop / create queue ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueState {
    Ready,
    Missing,
    Duplicate,
    /// Symlinks are never followed into a new archive (the
    /// target could be anywhere); shown in the queue so the
    /// user sees why it will not be included.
    Symlink,
    /// Present but never archivable as-is: a special file
    /// (FIFO/device/socket) or a name the create preflight
    /// would refuse (Windows-hostile, backslash, control or
    /// bidi characters). Queuing it as Ready was false-ready:
    /// expansion then skipped it or creation refused the
    /// whole queue.
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueItem {
    pub path: PathBuf,
    pub archive_name: String,
    pub is_dir: bool,
    pub size: u64,
    pub state: QueueState,
}

/// Files dropped/picked for a new archive. Adding the same path
/// twice is ignored; missing paths stay visible (marked).
#[derive(Clone, Debug, Default)]
pub struct DropQueue {
    pub items: Vec<QueueItem>,
}

/// Whether canonical path `c` is a Ready canonical path
/// or an ancestor/descendant of one: the same source
/// under another archive name is still one source.
fn canonical_overlaps(ready: &std::collections::BTreeSet<PathBuf>, c: &Path) -> bool {
    if c.ancestors()
        .skip(1)
        .any(|ancestor| ready.contains(ancestor))
    {
        return true;
    }
    // First Ready path at or after `c` in sorted order is
    // the only possible descendant candidate.
    ready.contains(c)
        || ready
            .range(c.to_path_buf()..)
            .next()
            .is_some_and(|r| r != c && r.starts_with(c))
}

/// Whether one queue item still describes a ready item
/// as `add_paths` would have judged it: a leaf archive
/// name the create preflight accepts, and a path that
/// still exists as the same kind (never a symlink or
/// special file). Queue fields are public, so every
/// surface that counts/promotes/expands Ready items
/// re-judges them instead of trusting the stored state.
fn queue_item_judged_ready(item: &QueueItem) -> bool {
    let name = &item.archive_name;
    if name.is_empty()
        || name.contains(['/', '\\'])
        || unsafe_entry_name(name)
        || crate::analysis::windows_hostile_name(name)
    {
        return false;
    }
    match fs::symlink_metadata(&item.path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && (meta.is_file() || meta.is_dir())
                && meta.is_dir() == item.is_dir
        }
        Err(_) => false,
    }
}

impl DropQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Indices of Ready items that still judge ready, in
    /// queue order: the first of a fold-duplicate or
    /// canonical-overlap set counts, later ones do not.
    fn judged_ready(&self) -> Vec<bool> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut canonicals: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        self.items
            .iter()
            .map(|item| {
                if item.state != QueueState::Ready || !queue_item_judged_ready(item) {
                    return false;
                }
                // Judge overlap before consuming the name
                // fold: an overlap-blocked item must not
                // poison the fold for a later disjoint
                // item with the same leaf name.
                let fold = crate::analysis::destination_fold(&item.archive_name);
                if seen.contains(&fold) {
                    return false;
                }
                match fs::canonicalize(&item.path) {
                    Ok(c) => {
                        if canonical_overlaps(&canonicals, &c) {
                            return false;
                        }
                        seen.insert(fold);
                        canonicals.insert(c);
                        true
                    }
                    Err(_) => false,
                }
            })
            .collect()
    }

    pub fn add_paths(&mut self, paths: &[PathBuf]) -> usize {
        // Hash membership, not a linear scan per path: at
        // the 100k-item cap the scan was quadratic.
        let mut seen_paths: HashSet<PathBuf> = self.items.iter().map(|i| i.path.clone()).collect();
        let judged = self.judged_ready();
        let mut ready_names: HashSet<String> = self
            .items
            .iter()
            .zip(judged.iter())
            .filter(|(_, ready)| **ready)
            .map(|(i, _)| crate::analysis::destination_fold(&i.archive_name))
            .collect();
        // Canonical Ready paths: an ancestor/descendant of
        // a Ready item would duplicate its subtree under
        // two names (agent create already refuses this).
        // BTreeSet, not a Vec scan per path: ancestor
        // membership plus one range probe for descendants
        // keeps 100k-path queueing out of quadratic time.
        let mut ready_canonical: std::collections::BTreeSet<PathBuf> = self
            .items
            .iter()
            .zip(judged.iter())
            .filter(|(_, ready)| **ready)
            .filter_map(|(i, _)| fs::canonicalize(&i.path).ok())
            .collect();
        let mut added = 0;
        for path in paths {
            if self.items.len() >= MAX_CREATE_ITEMS {
                break;
            }
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            // symlink_metadata, not metadata: a queued symlink
            // must be marked, not silently followed (its target
            // may live outside what the user meant to share).
            let meta = fs::symlink_metadata(path).ok();
            let is_symlink = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
            // `.`/`..` resolve to their real directory name;
            // the filesystem root has none and must not queue
            // as a Ready item named "item" to walk.
            let archive_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .or_else(|| {
                    fs::canonicalize(path)
                        .ok()
                        .and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned()))
                });
            let nameless = archive_name.is_none();
            let archive_name = archive_name.unwrap_or_else(|| "item".into());
            // Case/normalization-insensitive: `A.txt` +
            // `a.txt` both Ready was false-ready (create
            // preflight then refused the whole queue).
            let canonical = fs::canonicalize(path).ok();
            let overlaps_ready = canonical
                .as_ref()
                .is_some_and(|c| canonical_overlaps(&ready_canonical, c));
            let duplicate_name = overlaps_ready
                || ready_names.contains(&crate::analysis::destination_fold(&archive_name));
            let unsupported = meta.as_ref().is_some_and(|m| !m.is_dir() && !m.is_file())
                || archive_name.contains('\\')
                || unsafe_entry_name(&archive_name)
                || crate::analysis::windows_hostile_name(&archive_name);
            let state = if meta.is_none() || nameless {
                QueueState::Missing
            } else if is_symlink {
                QueueState::Symlink
            } else if unsupported {
                QueueState::Unsupported
            } else if duplicate_name {
                QueueState::Duplicate
            } else {
                QueueState::Ready
            };
            if state == QueueState::Ready {
                ready_names.insert(crate::analysis::destination_fold(&archive_name));
                if let Some(c) = canonical {
                    ready_canonical.insert(c);
                }
            }
            self.items.push(QueueItem {
                path: path.clone(),
                archive_name,
                is_dir: meta.as_ref().is_some_and(|m| m.is_dir()),
                size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                state,
            });
            added += 1;
        }
        added
    }

    /// Promote Duplicate items whose name fold is free
    /// *and* whose canonical path no longer overlaps a
    /// Ready item. Name-only promotion resurrected an
    /// ancestor/descendant duplicate (proof9 marking)
    /// whenever any unrelated item was removed.
    fn promote_duplicates(&mut self) {
        let judged = self.judged_ready();
        let mut seen: HashSet<String> = self
            .items
            .iter()
            .zip(judged.iter())
            .filter(|(_, ready)| **ready)
            .map(|(i, _)| crate::analysis::destination_fold(&i.archive_name))
            .collect();
        let mut ready_canonical: std::collections::BTreeSet<PathBuf> = self
            .items
            .iter()
            .zip(judged.iter())
            .filter(|(_, ready)| **ready)
            .filter_map(|(i, _)| fs::canonicalize(&i.path).ok())
            .collect();
        for item in &mut self.items {
            if item.state != QueueState::Duplicate {
                continue;
            }
            // A duplicate that no longer judges ready
            // (unsafe name, vanished path, symlink) stays
            // a duplicate; promotion must not resurrect it.
            if !queue_item_judged_ready(item) {
                continue;
            }
            let fold = crate::analysis::destination_fold(&item.archive_name);
            if seen.contains(&fold) {
                continue;
            }
            let canonical = fs::canonicalize(&item.path).ok();
            if canonical
                .as_ref()
                .is_some_and(|c| canonical_overlaps(&ready_canonical, c))
            {
                continue;
            }
            item.state = QueueState::Ready;
            seen.insert(fold);
            if let Some(c) = canonical {
                ready_canonical.insert(c);
            }
        }
    }

    pub fn remove(&mut self, index: usize) -> bool {
        if index < self.items.len() {
            self.items.remove(index);
            // Removing the first of two same-name items
            // promotes the duplicate back to Ready; without
            // this it stayed excluded forever in the GUI.
            self.promote_duplicates();
            true
        } else {
            false
        }
    }

    pub fn move_item(&mut self, index: usize, delta: isize) -> bool {
        if index >= self.items.len() {
            return false;
        }
        // Checked: hostile index/delta pairs overflowed the
        // isize addition (panic in debug, wrap in release).
        let Some(target) = (index as isize).checked_add(delta) else {
            return false;
        };
        if target < 0 || target as usize >= self.items.len() {
            return false;
        }
        self.items.swap(index, target as usize);
        true
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Remove the Ready items (they were just archived),
    /// keeping non-ready items queued instead of silently
    /// discarding them with the whole queue. Duplicates
    /// whose name is now free promote back to Ready.
    /// Returns how many items remain queued.
    pub fn clear_ready(&mut self) -> usize {
        self.items.retain(|i| i.state != QueueState::Ready);
        self.promote_duplicates();
        self.items.len()
    }

    pub fn ready_count(&self) -> usize {
        // Re-judged, not merely counted: a forged/stale
        // Ready state (unsafe name, fold duplicate,
        // vanished or symlinked path) is not ready.
        self.judged_ready().iter().filter(|ready| **ready).count()
    }

    /// Expand ready items into create items, walking directories
    /// recursively. Symlinks are skipped (never followed) and
    /// reported in the warnings.
    pub fn expand(&self) -> Result<(Vec<CreateItem>, Vec<String>)> {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let mut suppressed = 0usize;
        let mut total_bytes: u64 = 0;
        // Non-ready items are omitted from the archive;
        // name every omission instead of reporting a clean
        // success for a partial queue (callers that must be
        // all-or-nothing, like the agent facade, check
        // states themselves; GUI callers show these).
        let judged = self.judged_ready();
        for (item, ready) in self.items.iter().zip(judged.iter()) {
            if !ready {
                expand_warn(
                    &mut warnings,
                    &mut suppressed,
                    format!(
                        "queued item {} ({:?}) was not included",
                        item.path.display(),
                        item.state
                    ),
                );
            }
        }
        for (item, _) in self
            .items
            .iter()
            .zip(judged.iter())
            .filter(|(_, ready)| **ready)
        {
            // One vanished/unreadable subtree skips with a
            // warning like symlinks/specials, instead of
            // aborting expansion of everything else. Limit
            // errors still propagate (budget, not shape).
            match expand_path(
                &item.path,
                &item.archive_name,
                0,
                &mut total_bytes,
                &mut out,
                &mut warnings,
                &mut suppressed,
            ) {
                Ok(()) => {}
                Err(e @ ArchiveError::LimitExceeded(_)) => return Err(e),
                Err(e) => expand_warn(
                    &mut warnings,
                    &mut suppressed,
                    format!(
                        "skipped unreadable queued item {}: {e}",
                        item.path.display()
                    ),
                ),
            }
        }
        // Judge the resulting set, not just each source:
        // a tree colliding with itself (A.txt + a.txt)
        // expanded warning-free and create then refused
        // the whole queue. Surface preflight problems as
        // expansion warnings (agent create refuses on any
        // warning; the GUI shows them before writing).
        if !out.is_empty() {
            for problem in preflight_create(&out).problems {
                expand_warn(
                    &mut warnings,
                    &mut suppressed,
                    format!("expanded set cannot be archived as-is: {problem}"),
                );
            }
        }
        if suppressed > 0 {
            warnings.push(format!(
                "... and {suppressed} more expansion warning(s) (truncated)"
            ));
        }
        cap_problems(&mut warnings);
        Ok((out, warnings))
    }

    /// Write a new archive file. Refuses to overwrite an existing
    /// path (including through a symlink): `create_new` fails if
    /// anything is already there, so creating an archive can never
    /// silently destroy an existing file. Callers pick a fresh
    /// name (the GUI already uniquifies).
    pub fn create_file(&self, spec: CreateSpec, out_path: &Path) -> Result<(u64, Vec<String>)> {
        let (items, warnings) = self.expand()?;
        let bytes = create_archive(spec, &items)?;
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out_path)?;
        // A failed write must not leave a truncated archive
        // that looks like a finished one.
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(out_path);
            return Err(e.into());
        }
        Ok((bytes.len() as u64, warnings))
    }
}

/// Bounded expansion-warning sink: a tree of 100k symlinks
/// must not materialize 100k warning strings before the
/// caller's cap runs; the tail is counted, never dropped
/// silently.
fn expand_warn(warnings: &mut Vec<String>, suppressed: &mut usize, message: String) {
    if warnings.len() < 64 {
        warnings.push(message);
    } else {
        *suppressed += 1;
    }
}

fn expand_path(
    path: &Path,
    archive_name: &str,
    depth: usize,
    total_bytes: &mut u64,
    out: &mut Vec<CreateItem>,
    warnings: &mut Vec<String>,
    suppressed: &mut usize,
) -> Result<()> {
    if depth > MAX_CREATE_DEPTH {
        return Err(ArchiveError::LimitExceeded(format!(
            "folder nesting deeper than {MAX_CREATE_DEPTH} levels"
        )));
    }
    if out.len() >= MAX_CREATE_ITEMS {
        return Err(ArchiveError::LimitExceeded(format!(
            "more than {MAX_CREATE_ITEMS} items queued for one archive"
        )));
    }
    let meta = fs::symlink_metadata(path)?;
    if path.file_name().is_some_and(|name| name.to_str().is_none()) {
        // The archive name is the lossy rendering; archiving
        // under a mangled name silently is a false claim
        // about what was stored.
        expand_warn(
            warnings,
            suppressed,
            format!(
                "name is not valid UTF-8; archived as {archive_name:?}: {}",
                path.display()
            ),
        );
    }
    if meta.file_type().is_symlink() {
        expand_warn(
            warnings,
            suppressed,
            format!("skipped symlink: {}", path.display()),
        );
        return Ok(());
    }
    // A descendant whose name the create preflight would
    // refuse (Windows-hostile, backslash, control/bidi) is
    // skipped with a warning like a symlink, not included
    // so creation refuses the whole queue afterwards. The
    // top-level item was judged at queue time; descendants
    // were not judged anywhere.
    {
        let leaf = archive_name.rsplit('/').next().unwrap_or(archive_name);
        if archive_name.len() > 4096
            || archive_name.contains('\\')
            || unsafe_entry_name(archive_name)
            || unsafe_entry_name(leaf)
            || crate::analysis::windows_hostile_name(leaf)
        {
            expand_warn(
                warnings,
                suppressed,
                format!(
                    "skipped entry with a name archives cannot store safely: {}",
                    path.display()
                ),
            );
            return Ok(());
        }
    }
    if !meta.is_dir() && !meta.is_file() {
        // FIFO/device/socket: opening a FIFO would block the app
        // forever; special files are never archived.
        expand_warn(
            warnings,
            suppressed,
            format!(
                "skipped special file (not a regular file): {}",
                path.display()
            ),
        );
        return Ok(());
    }
    if meta.is_dir() {
        // Read the directory before including it: an
        // unreadable directory included as an empty folder
        // while the warning said "skipped" was a false
        // success for its whole subtree.
        let read_dir = fs::read_dir(path)?;
        out.push(CreateItem {
            archive_name: archive_name.to_string(),
            data: Vec::new(),
            is_dir: true,
            modified_unix: meta.modified().ok().and_then(system_time_to_unix),
        });
        // Unreadable children are named in warnings, never
        // silently dropped from the archive.
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in read_dir {
            // Bound the child list itself: a directory with
            // millions of entries must hit the item cap
            // before it is materialized, not after.
            if children.len() > MAX_CREATE_ITEMS {
                return Err(ArchiveError::LimitExceeded(format!(
                    "more than {MAX_CREATE_ITEMS} items queued for one archive"
                )));
            }
            match entry {
                Ok(e) => children.push(e.path()),
                Err(e) => expand_warn(
                    warnings,
                    suppressed,
                    format!("skipped unreadable entry in {}: {e}", path.display()),
                ),
            }
        }
        children.sort();
        for child in children {
            let Some(name) = child.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                expand_warn(
                    warnings,
                    suppressed,
                    format!("skipped nameless entry: {}", child.display()),
                );
                continue;
            };
            match expand_path(
                &child,
                &format!("{archive_name}/{name}"),
                depth + 1,
                total_bytes,
                out,
                warnings,
                suppressed,
            ) {
                Ok(()) => {}
                Err(e @ ArchiveError::LimitExceeded(_)) => return Err(e),
                Err(e) => expand_warn(
                    warnings,
                    suppressed,
                    format!("skipped unreadable entry {}: {e}", child.display()),
                ),
            }
        }
    } else {
        // Bounded, no-follow read: check the declared size
        // against the create budget first, then read through a
        // cap. On Unix O_NOFOLLOW closes the race where the
        // file is swapped for a symlink after the metadata
        // check above.
        *total_bytes = total_bytes
            .checked_add(meta.len())
            .ok_or_else(|| ArchiveError::LimitExceeded("queued size overflow".to_string()))?;
        if *total_bytes > MAX_CREATE_BYTES {
            return Err(ArchiveError::LimitExceeded(format!(
                "queued files exceed the {} in-memory create limit",
                format_size(MAX_CREATE_BYTES)
            )));
        }
        use std::io::Read as _;
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // O_NONBLOCK as well as O_NOFOLLOW: a regular
            // file swapped for a FIFO after the metadata
            // check must not block the open forever.
            opts.custom_flags(libc_o_nofollow() | libc_o_nonblock());
        }
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(ArchiveError::Invalid(
                "queued file changed type while queueing; try again",
            ));
        }
        let mut data = Vec::new();
        file.take(meta.len() + 1).read_to_end(&mut data)?;
        if data.len() as u64 != meta.len() {
            // Grew or shrank under us: either way the bytes
            // are not the file the queue judged.
            return Err(ArchiveError::Invalid(
                "file changed size while queueing; try again",
            ));
        }
        out.push(CreateItem {
            archive_name: archive_name.to_string(),
            data,
            is_dir: false,
            modified_unix: meta.modified().ok().and_then(system_time_to_unix),
        });
    }
    Ok(())
}

/// `O_NONBLOCK` without a libc dependency: Linux 04000,
/// macOS/BSD 0x0004.
#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0004
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        0o4000
    }
}

/// `O_NOFOLLOW` without a libc dependency (pure-Rust policy):
/// Linux 0400000, macOS/BSD 0x0100.
#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        0o400000
    }
}

/// True when a dropped/picked path looks like an archive we can open
/// (by magic bytes, not extension).
pub fn looks_like_archive(path: &Path) -> bool {
    // Never open a FIFO/device to sniff it: that blocks.
    if !fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(mut f) = open_regular_file(path) else {
        return false;
    };
    use std::io::{Read, Seek, SeekFrom};
    let mut head = [0u8; 512];
    let n = f.read(&mut head).unwrap_or(0);
    if ArchiveKind::detect(&head[..n]).is_some() {
        return true;
    }
    // ISO 9660's magic sits in the volume descriptor at sector
    // 16, far past any head buffer: probe it directly.
    let mut descriptor = [0u8; 6];
    f.seek(SeekFrom::Start(16 * 2048)).is_ok()
        && f.read_exact(&mut descriptor).is_ok()
        && matches!(descriptor[0], 0 | 1 | 2)
        && &descriptor[1..6] == b"CD001"
}

/// Clearly-labeled synthetic `.deb` for screenshot QA: a real
/// package shape (debian-binary + control.tar.gz with a
/// control file and a postinst script + data.tar.gz payload)
/// built through the real create path and opened through the
/// real DEB reader, so the listing is the payload tree and
/// inspect shows package metadata.
pub fn sample_deb_archive() -> ArchiveDoc {
    let member = |name: &str, data: &[u8]| {
        let mut out = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            1_700_000_000u64,
            0,
            0,
            0o100644,
            data.len()
        )
        .into_bytes();
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    };
    let item = |name: &str, data: &[u8]| CreateItem {
        archive_name: name.into(),
        data: data.to_vec(),
        is_dir: false,
        modified_unix: Some(1_700_000_000),
    };
    let spec = CreateSpec {
        format: CreateFormat::TarGz,
        level: CompressionLevel::Normal,
    };
    let control = create_archive(
        spec,
        &[
            item(
                "control",
                b"Package: crabby-sample\nVersion: 0.2.0\nArchitecture: amd64\nMaintainer: Crabby QA <qa@example.invalid>\nDescription: Synthetic sample package\n Built for screenshot QA.\n",
            ),
            item("postinst", b"#!/bin/sh\n# sample maintainer script, never executed\n"),
        ],
    )
    .expect("sample control tar builds");
    let data_tar = create_archive(
        spec,
        &[
            item(
                "usr/share/crabby-sample/readme.txt",
                b"Crabby Archive sample package payload.\n"
                    .repeat(8)
                    .as_slice(),
            ),
            item(
                "usr/share/crabby-sample/notes.md",
                b"# Sample\n\nDrop a real .deb on this window to open it.\n",
            ),
        ],
    )
    .expect("sample data tar builds");
    let mut deb = b"!<arch>\n".to_vec();
    deb.extend(member("debian-binary/", b"2.0\n"));
    deb.extend(member("control.tar.gz/", &control));
    deb.extend(member("data.tar.gz/", &data_tar));
    ArchiveDoc::open_bytes("crabby-sample_0.2.0_amd64.deb".into(), deb)
        .expect("synthetic deb parses")
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    // Promote on the rounded value too: 1 MiB - 1 byte is
    // "1.0 MB", never "1024.0 KB".
    while unit < UNITS.len() - 1 && (value >= 1024.0 || (unit > 0 && value >= 1023.95)) {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Sample archive for first launch / screenshot QA: real ZIP bytes
/// built through the same create path users hit; the caller labels
/// it as a sample.
/// Screenshot-QA ZIP64 document: a real forced-ZIP64 archive
/// opened through the normal parser (probe reports ZIP64).
pub fn sample_zip64_archive() -> ArchiveDoc {
    let mut w = ZipWriter::new();
    w.set_force_zip64(true);
    w.add_file(
        "Documents/readme.txt",
        b"ZIP64 sample document.\n".repeat(40).as_slice(),
        true,
    );
    w.add_file("Photos/index.csv", b"file,bytes\nbeach.jpg,204800\n", true);
    ArchiveDoc::open_bytes("sample-zip64.zip".into(), w.finish())
        .expect("forced ZIP64 sample opens")
}

/// Screenshot-QA split document: a real ZIP written as three
/// numeric volumes in a temp dir and opened from volume 2
/// through the split-join path.
pub fn sample_split_archive() -> ArchiveDoc {
    let bytes = create_archive(
        CreateSpec::default(),
        &[CreateItem {
            archive_name: "Documents/readme.txt".into(),
            data: b"Split sample document.\n".repeat(40),
            is_dir: false,
            modified_unix: None,
        }],
    )
    .expect("split sample creates");
    // Unique, freshly-created directory with create_new
    // volume files: a fixed predictable temp path let a
    // planted symlink redirect the sample writes onto an
    // arbitrary file. The doc retains the joined bytes, so
    // the directory is removed before returning.
    let cut = bytes.len() / 3;
    for attempt in 0..16u32 {
        let dir = std::env::temp_dir().join(format!(
            "crabby-archive-split-qa-{}-{}-{attempt}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        if fs::create_dir(&dir).is_err() {
            continue;
        }
        use std::io::Write as _;
        let write_new = |name: &str, part: &[u8]| -> bool {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(name))
                .and_then(|mut f| f.write_all(part))
                .is_ok()
        };
        let ok = write_new("sample.zip.001", &bytes[..cut])
            && write_new("sample.zip.002", &bytes[cut..cut * 2])
            && write_new("sample.zip.003", &bytes[cut * 2..]);
        let doc = ok
            .then(|| ArchiveDoc::open_path(&dir.join("sample.zip.002")).ok())
            .flatten();
        let _ = fs::remove_dir_all(&dir);
        if let Some(doc) = doc {
            return doc;
        }
    }
    panic!("split sample opens")
}

pub fn sample_archive() -> ArchiveDoc {
    let text = "Crabby Archive sample document.\n".repeat(40);
    let items = vec![
        CreateItem {
            archive_name: "Documents".into(),
            data: vec![],
            is_dir: true,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "Documents/readme.txt".into(),
            data: text.into_bytes(),
            is_dir: false,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "Documents/notes.md".into(),
            data: b"# Notes\n\nDrop a real archive on this window to open it.\n".repeat(12),
            is_dir: false,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "Photos".into(),
            data: vec![],
            is_dir: true,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "Photos/index.csv".into(),
            data: b"file,bytes\nbeach.jpg,204800\nfamily.jpg,183104\n".repeat(8),
            is_dir: false,
            modified_unix: None,
        },
        CreateItem {
            archive_name: "backup-manifest.json".into(),
            data: b"{\"app\":\"crabby-archive\",\"sample\":true}\n".repeat(6),
            is_dir: false,
            modified_unix: None,
        },
    ];
    let bytes = create_archive(CreateSpec::default(), &items).expect("sample zip");
    ArchiveDoc::open_bytes("sample-archive.zip (sample)".into(), bytes).expect("sample opens")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cb-arc-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn items() -> Vec<CreateItem> {
        vec![
            CreateItem {
                archive_name: "docs".into(),
                data: vec![],
                is_dir: true,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "docs/hello.txt".into(),
                data: b"hello crabby archive ".repeat(30),
                is_dir: false,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "data.bin".into(),
                data: (0..5000u32).map(|i| (i % 251) as u8).collect(),
                is_dir: false,
                modified_unix: None,
            },
        ]
    }

    #[test]
    fn split_numeric_zip_set_opens_from_any_volume() {
        let bytes = create_archive(CreateSpec::default(), &items()).unwrap();
        let dir = tempdir("split-zip");
        let cut = bytes.len() / 3;
        fs::write(dir.join("a.zip.001"), &bytes[..cut]).unwrap();
        fs::write(dir.join("a.zip.002"), &bytes[cut..cut * 2]).unwrap();
        fs::write(dir.join("a.zip.003"), &bytes[cut * 2..]).unwrap();
        for vol in ["a.zip.001", "a.zip.002", "a.zip.003"] {
            let doc = ArchiveDoc::open_path(&dir.join(vol)).unwrap();
            assert_eq!(doc.volume_count, 3, "{vol}");
            assert_eq!(doc.file_count(), 2);
            assert!(!doc.probe.needs_other_volumes());
        }
        let doc = ArchiveDoc::open_path(&dir.join("a.zip.002")).unwrap();
        let out = dir.join("out");
        doc.extract_all(&out, Overwrite::Fail).unwrap();
        assert_eq!(
            fs::read(out.join("docs/hello.txt")).unwrap(),
            b"hello crabby archive ".repeat(30)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_numeric_missing_volume_is_named() {
        let bytes = create_archive(CreateSpec::default(), &items()).unwrap();
        let dir = tempdir("split-missing");
        fs::write(dir.join("a.7z.002"), &bytes[..10]).unwrap();
        let err = ArchiveDoc::open_path(&dir.join("a.7z.002")).unwrap_err();
        assert!(
            matches!(err, ArchiveError::MissingVolume(ref n) if n == "a.7z.001"),
            "{err}"
        );
        // Gap in the middle: opened .003, .002 absent.
        fs::write(dir.join("a.7z.001"), &bytes[..10]).unwrap();
        fs::write(dir.join("a.7z.003"), &bytes[..10]).unwrap();
        fs::remove_file(dir.join("a.7z.002")).unwrap();
        let err = ArchiveDoc::open_path(&dir.join("a.7z.003")).unwrap_err();
        assert!(
            matches!(err, ArchiveError::MissingVolume(ref n) if n == "a.7z.002"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_spanned_zip_set_opens() {
        let bytes = create_archive(CreateSpec::default(), &items()).unwrap();
        let dir = tempdir("split-spanned");
        let cut = bytes.len() / 2;
        fs::write(dir.join("a.z01"), &bytes[..cut]).unwrap();
        fs::write(dir.join("a.zip"), &bytes[cut..]).unwrap();
        let doc = ArchiveDoc::open_path(&dir.join("a.zip")).unwrap();
        assert_eq!(doc.volume_count, 2);
        assert_eq!(doc.file_count(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_spanned_infozip_style_opens() {
        // Info-ZIP `zip -s` layout: PK\x07\x08 spanning signature,
        // local offsets absolute in joined stream, EOCD disk
        // numbers set and CD offset relative to last disk.
        let plain = create_archive(CreateSpec::default(), &items()).unwrap();
        let mut bytes = b"PK\x07\x08".to_vec();
        bytes.extend_from_slice(&plain);
        // Patch every central local-header offset by +4.
        let mut i = 0;
        while i + 46 <= bytes.len() {
            if &bytes[i..i + 4] == b"PK\x01\x02" {
                let off = u32::from_le_bytes(bytes[i + 42..i + 46].try_into().unwrap()) + 4;
                bytes[i + 42..i + 46].copy_from_slice(&off.to_le_bytes());
            }
            i += 1;
        }
        let cut = bytes.len() / 2;
        let eocd = bytes.len() - 22;
        bytes[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
        bytes[eocd + 6..eocd + 8].copy_from_slice(&1u16.to_le_bytes());
        let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) + 4;
        bytes[eocd + 16..eocd + 20].copy_from_slice(&(cd - cut as u32).to_le_bytes());
        let dir = tempdir("split-infozip");
        fs::write(dir.join("a.z01"), &bytes[..cut]).unwrap();
        fs::write(dir.join("a.zip"), &bytes[cut..]).unwrap();
        let doc = ArchiveDoc::open_path(&dir.join("a.zip")).unwrap();
        assert_eq!(doc.volume_count, 2);
        assert_eq!(doc.file_count(), 2);
        assert_eq!(doc.test_integrity().failed().len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_round_trip_and_lenient_parse() {
        let mut prefs = ArchivePrefs {
            spec: CreateSpec {
                format: CreateFormat::SevenZip,
                level: CompressionLevel::Maximum,
            },
            sort: SortKey::ModifiedDesc,
            overwrite: Overwrite::Replace,
            recent: vec![],
            ..Default::default()
        };
        prefs.note_opened(Path::new("/tmp/a.zip"));
        prefs.note_opened(Path::new("/tmp/b.7z"));
        prefs.note_opened(Path::new("/tmp/a.zip"));
        assert_eq!(prefs.recent.len(), 2);
        assert_eq!(prefs.recent[0], PathBuf::from("/tmp/a.zip"));
        let text = serialize_archive_prefs(&prefs);
        assert_eq!(parse_archive_prefs(&text), prefs);
        // Strict load (Leap-5): a corrupt known line fails the
        // whole load (defaults + load_failed, save refused)
        // instead of applying a prefix and clobbering the file.
        let parsed = parse_archive_prefs("format=bogus\nlevel=fast\nsort=name\nrecent=/x.zip\n");
        assert!(parsed.load_failed);
        assert_eq!(parsed.spec.level, CompressionLevel::Normal);
        assert!(parse_archive_prefs("???\n").load_failed);
        assert!(parse_archive_prefs("level=fast\nlevel=store\n").load_failed);
        // Unknown future lines are preserved verbatim across save.
        let parsed = parse_archive_prefs("level=fast\nfuture_setting=on\nrecent=/x.zip\n");
        assert!(!parsed.load_failed);
        assert_eq!(parsed.spec.level, CompressionLevel::Fast);
        assert_eq!(parsed.unknown_lines, vec!["future_setting=on"]);
        let round = parse_archive_prefs(&serialize_archive_prefs(&parsed));
        assert_eq!(round, parsed);
    }

    #[test]
    fn create_levels_produce_ordered_sizes() {
        let items = vec![CreateItem {
            archive_name: "log.txt".into(),
            data: (0..400u32)
                .flat_map(|i| format!("record {i}: the quick brown fox {}\n", i % 37).into_bytes())
                .collect(),
            is_dir: false,
            modified_unix: None,
        }];
        let size = |level| {
            create_archive(
                CreateSpec {
                    format: CreateFormat::Zip,
                    level,
                },
                &items,
            )
            .unwrap()
            .len()
        };
        assert!(size(CompressionLevel::Normal) < size(CompressionLevel::Fast));
        assert!(size(CompressionLevel::Maximum) <= size(CompressionLevel::Normal));
        assert!(size(CompressionLevel::Store) > size(CompressionLevel::Fast));
    }

    #[test]
    fn zip_round_trip_create_open_extract() {
        let bytes = create_archive(CreateSpec::default(), &items()).unwrap();
        let doc = ArchiveDoc::open_bytes("a.zip".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Zip));
        assert_eq!(doc.file_count(), 2);
        assert!(!doc.has_encrypted());
        let hello = doc
            .entries
            .iter()
            .find(|e| e.name == "docs/hello.txt")
            .unwrap();
        assert_eq!(hello.method, "Deflate");
        assert!(hello.ratio_percent().unwrap() < 50.0);
        assert_eq!(
            doc.read_entry(hello.index).unwrap(),
            b"hello crabby archive ".repeat(30)
        );
        let dir = tempdir("zip-rt");
        let report = doc.extract_all(&dir, Overwrite::Fail).unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(
            fs::read(dir.join("docs/hello.txt")).unwrap(),
            b"hello crabby archive ".repeat(30)
        );
        assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
        let skipped = doc.extract_all(&dir, Overwrite::Skip).unwrap();
        assert_eq!(skipped.skipped.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_and_targz_round_trip() {
        for format in [CreateFormat::Tar, CreateFormat::TarGz] {
            let spec = CreateSpec {
                format,
                level: CompressionLevel::Normal,
            };
            let bytes = create_archive(spec, &items()).unwrap();
            let doc = ArchiveDoc::open_bytes("a.tar".into(), bytes).unwrap();
            assert_eq!(doc.file_count(), 2, "{format:?}");
            assert!(doc.test_integrity().is_clean(), "{format:?}");
            let dir = tempdir(&format!("tar-{}", format.extension()));
            doc.extract_all(&dir, Overwrite::Replace).unwrap();
            assert!(dir.join("docs/hello.txt").exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn sevenzip_round_trip_create_open_extract() {
        for (level, method) in [
            (CompressionLevel::Normal, "LZMA"),
            (CompressionLevel::Store, "Copy"),
        ] {
            let spec = CreateSpec {
                format: CreateFormat::SevenZip,
                level,
            };
            let mut queue = items();
            queue.push(CreateItem {
                archive_name: "docs/empty.txt".into(),
                data: vec![],
                is_dir: false,
                modified_unix: None,
            });
            let bytes = create_archive(spec, &queue).unwrap();
            assert!(crabby_core::sevenzip::is_7z(&bytes), "{level:?}");
            let doc = ArchiveDoc::open_bytes("a.7z".into(), bytes).unwrap();
            assert_eq!(
                doc.format,
                ArchiveKind::Core(ArchiveFormat::SevenZip),
                "{level:?}"
            );
            assert_eq!(doc.file_count(), 3, "{level:?}");
            assert!(!doc.has_encrypted());
            let hello = doc
                .entries
                .iter()
                .find(|e| e.name == "docs/hello.txt")
                .unwrap();
            assert_eq!(hello.method, method, "{level:?}");
            assert_eq!(
                doc.read_entry(hello.index).unwrap(),
                b"hello crabby archive ".repeat(30)
            );
            let empty = doc
                .entries
                .iter()
                .find(|e| e.name == "docs/empty.txt")
                .unwrap();
            assert_eq!(doc.read_entry(empty.index).unwrap(), b"");
            assert!(doc.test_integrity().is_clean(), "{level:?}");
            let dir = tempdir(&format!("7z-{method}"));
            let report = doc.extract_all(&dir, Overwrite::Fail).unwrap();
            assert_eq!(report.written.len(), 3);
            assert_eq!(
                fs::read(dir.join("docs/hello.txt")).unwrap(),
                b"hello crabby archive ".repeat(30)
            );
            assert!(dir.join("docs/empty.txt").exists());
            let _ = fs::remove_dir_all(&dir);
        }
        // Format cycle visits every writable format exactly once.
        let mut seen = Vec::new();
        let mut format = CreateFormat::Zip;
        for _ in 0..CreateFormat::all().len() {
            seen.push(format);
            format = format.next();
        }
        assert_eq!(format, CreateFormat::Zip);
        assert_eq!(seen.len(), CreateFormat::all().len());
        for format in CreateFormat::all() {
            assert!(seen.contains(&format), "{format:?} unreachable in cycle");
        }
        assert_eq!(CreateFormat::SevenZip.label(), "7Z");
        assert_eq!(CreateFormat::SevenZip.extension(), "7z");
    }

    #[test]
    fn store_level_does_not_compress() {
        let stored = create_archive(
            CreateSpec {
                format: CreateFormat::Zip,
                level: CompressionLevel::Store,
            },
            &items(),
        )
        .unwrap();
        let deflated = create_archive(CreateSpec::default(), &items()).unwrap();
        assert!(stored.len() > deflated.len());
        let doc = ArchiveDoc::open_bytes("s.zip".into(), stored).unwrap();
        assert!(doc
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .all(|e| e.method == "Stored"));
    }

    #[test]
    fn path_slip_entries_rejected_before_any_write() {
        let mut w = ZipWriter::new();
        w.add_file("good.txt", b"good", false);
        w.add_file("../evil.txt", b"evil", false);
        let doc = ArchiveDoc::open_bytes("evil.zip".into(), w.finish()).unwrap();
        let dir = tempdir("slip");
        let dest = dir.join("out");
        let err = doc.extract_all(&dest, Overwrite::Replace).unwrap_err();
        assert!(matches!(err, ArchiveError::UnsafePath(_)), "{err}");
        assert!(!dest.join("good.txt").exists(), "preflight wrote a file");
        assert!(!dir.join("evil.txt").exists(), "path slip escaped");
        for name in ["/abs.txt", "C:\\win.txt", "a/../../b.txt"] {
            let mut w = ZipWriter::new();
            w.add_file(name, b"x", false);
            let doc = ArchiveDoc::open_bytes("e.zip".into(), w.finish()).unwrap();
            assert!(
                doc.extract_all(&dest, Overwrite::Replace).is_err(),
                "{name} must be rejected"
            );
        }
        let bad = vec![CreateItem {
            archive_name: "../evil.txt".into(),
            data: b"x".to_vec(),
            is_dir: false,
            modified_unix: None,
        }];
        assert!(create_archive(CreateSpec::default(), &bad).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_zip_flag_detected_and_refused() {
        let mut bytes = create_archive(
            CreateSpec {
                format: CreateFormat::Zip,
                level: CompressionLevel::Store,
            },
            &[CreateItem {
                archive_name: "secret.txt".into(),
                data: b"classified".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        bytes[6] |= 1; // local header flags
        let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bytes[cd + 8] |= 1; // central directory flags
        let doc = ArchiveDoc::open_bytes("secret.zip".into(), bytes).unwrap();
        assert!(doc.has_encrypted());
        assert_eq!(doc.entries[0].encryption, Encryption::Yes);
        assert!(doc.read_entry(0).is_err());
        let dir = tempdir("enc");
        assert!(doc.extract_all(&dir, Overwrite::Replace).is_err());
        let report = doc.test_integrity();
        assert_eq!(report.results[0].1, EntryStatus::EncryptedSkipped);
        assert!(report.summary().contains("password-protected"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zipcrypto_password_read_preview_test_extract() {
        use crabby_core::zipcrypto::test_fixtures::{build_zip, FixtureEntry};
        let secret = b"traditional password contents ".repeat(30);
        let bytes = build_zip(&[
            FixtureEntry {
                password: None,
                ..FixtureEntry::encrypted("open.txt", b"not secret", b"pw")
            },
            FixtureEntry {
                compress: true,
                ..FixtureEntry::encrypted("docs/secret.txt", &secret, b"correct horse")
            },
        ]);
        let doc = ArchiveDoc::open_bytes("mixed.zip".into(), bytes).unwrap();
        assert!(doc.has_encrypted());
        assert_eq!(doc.encrypted_count(), 1);

        // No password / wrong password: honest refusal.
        let err = doc.read_entry(1).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(1, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        // Correct password; unencrypted entry ignores it.
        assert_eq!(
            doc.read_entry_with_password(1, Some(b"correct horse"))
                .unwrap(),
            secret
        );
        assert_eq!(
            doc.read_entry_with_password(0, Some(b"correct horse"))
                .unwrap(),
            b"not secret"
        );
        match doc
            .preview_entry_with_password(1, 64, Some(b"correct horse"))
            .unwrap()
        {
            EntryPreview::Text { text, .. } => {
                assert!(text.starts_with("traditional password"), "{text}")
            }
            other => panic!("expected text preview, got {other:?}"),
        }
        assert!(doc.preview_entry(1, 64).is_err());

        // Integrity: skipped without, OK with, FAILED with wrong.
        let report = doc.test_integrity();
        assert_eq!(report.results[1].1, EntryStatus::EncryptedSkipped);
        let report = doc.test_integrity_with_password(Some(b"correct horse"));
        assert!(report.is_clean(), "{:?}", report.results);
        assert_eq!(report.ok_count(), 2);
        let report = doc.test_integrity_with_password(Some(b"wrong"));
        assert_eq!(report.failed().len(), 1);
        assert!(
            matches!(&report.failed()[0].1, EntryStatus::Failed(m) if m.contains("wrong password")),
            "{:?}",
            report.failed()
        );

        // Extract: no/wrong password writes nothing at all
        // (preflight + verify pass), correct password extracts
        // the whole mixed archive.
        let dir = tempdir("zipcrypto");
        let dest = dir.join("out");
        assert!(doc.extract_all(&dest, Overwrite::Replace).is_err());
        assert!(!dest.join("open.txt").exists());
        let err = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"wrong"))
            .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert!(
            !dest.join("open.txt").exists(),
            "wrong password wrote files"
        );
        assert!(!dest.join("docs/secret.txt").exists());
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"correct horse"))
            .unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(fs::read(dest.join("docs/secret.txt")).unwrap(), secret);
        assert_eq!(fs::read(dest.join("open.txt")).unwrap(), b"not secret");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn winzip_aes_password_read_preview_test_extract() {
        use crabby_core::zipcrypto::test_fixtures::{build_winzip_aes_zip, AesFixtureEntry};
        let secret = b"winzip aes password contents ".repeat(30);
        let bytes = build_winzip_aes_zip(&[AesFixtureEntry::new(
            "docs/secret.txt",
            &secret,
            b"correct horse",
        )]);
        let doc = ArchiveDoc::open_bytes("aes.zip".into(), bytes).unwrap();
        assert_eq!(doc.entries[0].method, "AES");
        assert!(doc.has_encrypted());
        // No password / wrong password: honest refusal.
        let err = doc.read_entry_with_password(0, None).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(0, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        // Correct password: read + preview.
        assert_eq!(
            doc.read_entry_with_password(0, Some(b"correct horse"))
                .unwrap(),
            secret
        );
        let preview = doc
            .preview_entry_with_password(0, 64, Some(b"correct horse"))
            .unwrap();
        match preview {
            EntryPreview::Text { text, .. } => {
                assert!(text.starts_with("winzip aes password"), "{text}")
            }
            other => panic!("expected text preview, got {other:?}"),
        }
        // Integrity: OK with the password, FAILED (not
        // skipped) with a wrong one, skipped without.
        let report = doc.test_integrity_with_password(Some(b"correct horse"));
        assert_eq!(report.results[0].1, EntryStatus::Ok);
        let report = doc.test_integrity_with_password(Some(b"wrong"));
        assert!(
            matches!(&report.failed()[0].1, EntryStatus::Failed(m) if m.contains("wrong password")),
            "{:?}",
            report.results
        );
        let report = doc.test_integrity();
        assert_eq!(report.results[0].1, EntryStatus::EncryptedSkipped);
        // Extract: no/wrong password writes nothing, correct
        // password extracts.
        let dir = tempdir("winzip-aes");
        let dest = dir.join("out");
        let err = doc
            .extract_all_with_password(&dest, Overwrite::Replace, None)
            .unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"wrong"))
            .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert!(
            !dest.join("docs/secret.txt").exists(),
            "wrong password wrote files"
        );
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"correct horse"))
            .unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(fs::read(dest.join("docs/secret.txt")).unwrap(), secret);
        let _ = fs::remove_dir_all(&dir);
    }

    fn hex_fixture(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn sevenzip_aes_password_read_preview_test_extract() {
        // Core's spec-built LZMA+AES fixture (hashlib KDF +
        // OpenSSL AES + liblzma; provenance in
        // docs/CORE_SUITE_GAPS.md). Low cycle count keeps the
        // debug-build KDF cheap; the cycles=19 Deflate+AES
        // solid fixture is covered in core and spot-checked
        // through the app below.
        let bytes = hex_fixture(include_str!("../../core/src/sevenzip_fixture_aes_lzma.hex"));
        let doc = ArchiveDoc::open_bytes("aes.7z".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::SevenZip));
        assert!(doc.has_encrypted());
        assert_eq!(doc.encrypted_count(), 1);
        assert_eq!(doc.entries[0].method, "LZMA+AES-256");
        let password = b"lzma-secret";
        let secret = b"LZMA then AES-256: the usual 7-Zip chain. ".repeat(20);
        // No password / wrong password: honest refusal.
        let err = doc.read_entry(0).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(0, Some(b"wrong")).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        // Correct password: read + preview.
        assert_eq!(
            doc.read_entry_with_password(0, Some(password)).unwrap(),
            secret
        );
        match doc
            .preview_entry_with_password(0, 64, Some(password))
            .unwrap()
        {
            EntryPreview::Text { text, .. } => {
                assert!(text.starts_with("LZMA then AES-256"), "{text}")
            }
            other => panic!("expected text preview, got {other:?}"),
        }
        assert!(doc.preview_entry(0, 64).is_err());
        // Integrity: skipped without, OK with, FAILED with wrong.
        let report = doc.test_integrity();
        assert_eq!(report.results[0].1, EntryStatus::EncryptedSkipped);
        let report = doc.test_integrity_with_password(Some(password));
        assert!(report.is_clean(), "{:?}", report.results);
        assert_eq!(report.ok_count(), 1);
        let report = doc.test_integrity_with_password(Some(b"wrong"));
        assert_eq!(report.failed().len(), 1);
        // Extract: no/wrong password writes nothing, correct
        // password extracts.
        let dir = tempdir("7z-aes");
        let dest = dir.join("out");
        let err = doc.extract_all(&dest, Overwrite::Replace).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert!(!dest.exists());
        let err = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"wrong"))
            .unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        assert!(!dest.join("lzma-aes.txt").exists());
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(password))
            .unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(fs::read(dest.join("lzma-aes.txt")).unwrap(), secret);
        let _ = fs::remove_dir_all(&dir);

        // Solid Deflate+AES at the default cycles=19, non-ASCII
        // password, through the app listing/read path.
        let bytes = hex_fixture(include_str!(
            "../../core/src/sevenzip_fixture_aes_deflate.hex"
        ));
        let doc = ArchiveDoc::open_bytes("solid-aes.7z".into(), bytes).unwrap();
        assert_eq!(doc.encrypted_count(), 2);
        assert_eq!(doc.entries[0].method, "Deflate+AES-256");
        assert_eq!(
            doc.read_entry_with_password(0, Some("pässwörd-7z".as_bytes()))
                .unwrap(),
            b"AES-256 encrypted deflate content in 7z! ".repeat(12)
        );
    }

    #[test]
    fn sevenzip_aes_encrypted_header_open_with_password() {
        // Header-encrypted fixture: cannot list without the
        // password, opens with it, and the password is not
        // retained (reads still take it explicitly).
        let bytes = hex_fixture(include_str!(
            "../../core/src/sevenzip_fixture_aes_header.hex"
        ));
        let err = ArchiveDoc::open_bytes("hdr.7z".into(), bytes.clone()).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err =
            ArchiveDoc::open_bytes_with_password("hdr.7z".into(), bytes.clone(), Some(b"wrong"))
                .unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        let doc = ArchiveDoc::open_bytes_with_password("hdr.7z".into(), bytes, Some(b"header-pw"))
            .unwrap();
        assert_eq!(doc.entries.len(), 2);
        assert_eq!(doc.entries[0].name, "secret.txt");
        assert!(doc.entries[0].encryption.is_encrypted());
        assert!(doc.read_entry(0).is_err());
        assert_eq!(
            doc.read_entry_with_password(0, Some(b"header-pw")).unwrap(),
            b"header-encrypted secret file contents\n".repeat(4)
        );
        assert_eq!(
            doc.read_entry_with_password(1, Some(b"header-pw")).unwrap(),
            b""
        );
        let report = doc.test_integrity_with_password(Some(b"header-pw"));
        assert!(report.is_clean(), "{:?}", report.results);
        let dir = tempdir("7z-aes-header");
        let dest = dir.join("out");
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"header-pw"))
            .unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(
            fs::read(dest.join("secret.txt")).unwrap(),
            b"header-encrypted secret file contents\n".repeat(4)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rar4_aes_password_read_test_extract() {
        // Independently generated fixtures (provenance in
        // core's rar tests): entry-encrypted and
        // header-encrypted RAR4, password "pässwörd-🔑".
        const PW: &[u8] = "pässwörd-🔑".as_bytes();
        let secret = b"RAR4 stored secret contents, AES-128 CBC.\n".repeat(3);
        let bytes = hex_fixture(include_str!("../../core/src/rar4_fixture_entry_crypt.hex"));
        let doc = ArchiveDoc::open_bytes("secret.rar".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Rar));
        assert_eq!(doc.entries.len(), 3);
        assert!(doc.has_encrypted());
        assert!(doc.has_decryptable_encrypted());
        assert!(doc.entries[0].decryptable);
        // Compressed+encrypted is decryptable in principle; this
        // fixture's payload is filler, not a real stream (core
        // tests cover real decrypt-then-unpack).
        assert!(doc.entries[2].decryptable);
        let err = doc.read_entry(0).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(0, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(doc.read_entry_with_password(0, Some(PW)).unwrap(), secret);
        let err = doc.read_entry_with_password(2, Some(PW)).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        // Integrity: secret/plain OK, corrupt compressed entry
        // FAILED (tested, never skipped or claimed verified).
        let report = doc.test_integrity_with_password(Some(PW));
        assert_eq!(report.results[0].1, EntryStatus::Ok);
        assert_eq!(report.results[1].1, EntryStatus::Ok);
        assert!(matches!(report.results[2].1, EntryStatus::Failed(_)));
        let report = doc.test_integrity_with_password(Some(b"wrong"));
        assert!(matches!(report.results[0].1, EntryStatus::Failed(_)));
        // Selective extract: wrong password writes nothing.
        let dir = tempdir("rar4-aes");
        let dest = dir.join("out");
        assert!(doc
            .extract_with_password(&[0, 1], &dest, Overwrite::Replace, Some(b"wrong"))
            .is_err());
        assert!(!dest.join("secret.txt").exists());
        let report = doc
            .extract_with_password(&[0, 1], &dest, Overwrite::Replace, Some(PW))
            .unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(fs::read(dest.join("secret.txt")).unwrap(), secret);
        let _ = fs::remove_dir_all(&dir);

        // Header-encrypted: cannot list without the password.
        let bytes = hex_fixture(include_str!("../../core/src/rar4_fixture_header_crypt.hex"));
        let err = ArchiveDoc::open_bytes("hidden.rar".into(), bytes.clone()).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = ArchiveDoc::open_bytes_with_password(
            "hidden.rar".into(),
            bytes.clone(),
            Some(b"wrong"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let doc =
            ArchiveDoc::open_bytes_with_password("hidden.rar".into(), bytes, Some(PW)).unwrap();
        assert_eq!(doc.entries.len(), 1);
        assert_eq!(doc.entries[0].name, "hidden.txt");
        assert_eq!(doc.read_entry_with_password(0, Some(PW)).unwrap(), secret);
        let dir = tempdir("rar4-aes-hdr");
        let dest = dir.join("out");
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(PW))
            .unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(fs::read(dest.join("hidden.txt")).unwrap(), secret);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sevenzip_py7zr_interop_open_read_extract() {
        // Third-party interop through the app model: archives
        // written by py7zr 1.1.4 (provenance in core's
        // sevenzip tests / docs/CORE_SUITE_GAPS.md), not the
        // spec-built fixtures above.
        let hello = b"py7zr-written AES-256 interop fixture for CrabbyFiles.\n".repeat(8);
        // AES-encrypted entries, plain header.
        let bytes = hex_fixture(include_str!(
            "../../core/src/sevenzip_fixture_py7zr_aes.hex"
        ));
        let doc = ArchiveDoc::open_bytes("py7zr-aes.7z".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::SevenZip));
        assert_eq!(doc.entries.len(), 3);
        assert_eq!(doc.entries[0].method, "AES-256+LZMA2");
        assert!(doc.has_encrypted());
        let err = doc.read_entry(0).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(0, Some(b"wrong")).unwrap_err();
        assert!(
            err.to_string().contains("wrong password or corrupt"),
            "{err}"
        );
        assert_eq!(
            doc.read_entry_with_password(0, Some(b"py7zr-secret"))
                .unwrap(),
            hello
        );
        let report = doc.test_integrity_with_password(Some(b"py7zr-secret"));
        assert!(report.is_clean(), "{:?}", report.results);
        let dir = tempdir("7z-py7zr-aes");
        let dest = dir.join("out");
        let report = doc
            .extract_all_with_password(&dest, Overwrite::Replace, Some(b"py7zr-secret"))
            .unwrap();
        assert_eq!(report.written.len(), 3);
        assert_eq!(fs::read(dest.join("hello.txt")).unwrap(), hello);
        let _ = fs::remove_dir_all(&dir);

        // Header-encrypted ("encrypt file names"): cannot list
        // without the password, opens and extracts with it.
        let bytes = hex_fixture(include_str!(
            "../../core/src/sevenzip_fixture_py7zr_aes_header.hex"
        ));
        let err = ArchiveDoc::open_bytes("py7zr-hdr.7z".into(), bytes.clone()).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let doc = ArchiveDoc::open_bytes_with_password(
            "py7zr-hdr.7z".into(),
            bytes,
            Some(b"py7zr-header"),
        )
        .unwrap();
        assert_eq!(doc.entries.len(), 3);
        assert_eq!(doc.entries[0].name, "hello.txt");
        assert_eq!(
            doc.read_entry_with_password(0, Some(b"py7zr-header"))
                .unwrap(),
            hello
        );
    }

    #[test]
    fn rar5_aes_password_read_preview_test_extract() {
        // Core's independently generated RAR5 fixtures (Python
        // hashlib PBKDF2 + openssl AES-256-CBC; provenance in
        // core's rar tests). Password is UTF-8 bytes.
        let password = "p\u{e4}ssw\u{f6}rd-rar5".as_bytes();
        let bytes = hex_fixture(include_str!("../../core/src/rar5_fixture_entry_crypt.hex"));
        let doc = ArchiveDoc::open_bytes("secret.rar".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Rar));
        assert_eq!(doc.encrypted_count(), 2);
        assert!(doc.has_decryptable_encrypted());
        assert!(doc.entries[0].decryptable);
        // Compressed+encrypted is decryptable in principle; this
        // fixture's payload is filler, not a real stream (core
        // tests cover real decrypt-then-unpack).
        assert!(doc.entries[2].decryptable);
        let secret = b"stored secret contents, RAR5 AES-256!\n".repeat(3);
        let err = doc.read_entry(0).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err = doc.read_entry_with_password(0, Some(b"wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(
            doc.read_entry_with_password(0, Some(password)).unwrap(),
            secret
        );
        match doc
            .preview_entry_with_password(0, 64, Some(password))
            .unwrap()
        {
            EntryPreview::Text { text, .. } => {
                assert!(text.starts_with("stored secret"), "{text}")
            }
            other => panic!("expected text preview, got {other:?}"),
        }
        // Integrity: encrypted skipped without a password;
        // secret+public OK with it, the corrupt compressed
        // fixture entry FAILED; wrong password fails both
        // encrypted entries on their check values.
        let report = doc.test_integrity();
        assert_eq!(report.results[0].1, EntryStatus::EncryptedSkipped);
        assert_eq!(report.results[2].1, EntryStatus::EncryptedSkipped);
        let report = doc.test_integrity_with_password(Some(password));
        assert_eq!(report.results[0].1, EntryStatus::Ok);
        assert_eq!(report.results[1].1, EntryStatus::Ok);
        assert!(matches!(report.results[2].1, EntryStatus::Failed(_)));
        let report = doc.test_integrity_with_password(Some(b"wrong"));
        assert_eq!(report.failed().len(), 2);
        // Extract selected decryptable entries; wrong/no password
        // writes nothing. Extract-all fails on the corrupt
        // compressed fixture entry and writes nothing.
        let dir = tempdir("rar5-aes");
        let dest = dir.join("out");
        let err = doc.extract(&[0, 1], &dest, Overwrite::Replace).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        assert!(!dest.exists());
        let err = doc
            .extract_with_password(&[0, 1], &dest, Overwrite::Replace, Some(b"wrong"))
            .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert!(!dest.join("secret.txt").exists());
        let report = doc
            .extract_with_password(&[0, 1], &dest, Overwrite::Replace, Some(password))
            .unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(fs::read(dest.join("secret.txt")).unwrap(), secret);
        let err = doc
            .extract_all_with_password(&dir.join("all"), Overwrite::Replace, Some(password))
            .unwrap_err();
        assert!(err.to_string().contains("compressed block"), "{err}");
        assert!(!dir.join("all/secret.txt").exists());
        let _ = fs::remove_dir_all(&dir);

        // Header-encrypted RAR5: cannot list without the
        // password, opens with it, password not retained.
        let bytes = hex_fixture(include_str!("../../core/src/rar5_fixture_header_crypt.hex"));
        let err = ArchiveDoc::open_bytes("hdr.rar".into(), bytes.clone()).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let err =
            ArchiveDoc::open_bytes_with_password("hdr.rar".into(), bytes.clone(), Some(b"wrong"))
                .unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let doc =
            ArchiveDoc::open_bytes_with_password("hdr.rar".into(), bytes, Some(password)).unwrap();
        assert_eq!(doc.entries[0].name, "hidden/name.txt");
        assert!(doc.read_entry(0).is_err());
        assert_eq!(
            doc.read_entry_with_password(0, Some(password)).unwrap(),
            b"header-encrypted archive payload 0123456789"
        );
        let report = doc.test_integrity_with_password(Some(password));
        assert!(report.is_clean(), "{:?}", report.results);
    }

    #[test]
    fn integrity_test_catches_corruption() {
        let mut bytes = create_archive(
            CreateSpec {
                format: CreateFormat::Zip,
                level: CompressionLevel::Store,
            },
            &[CreateItem {
                archive_name: "a.txt".into(),
                data: b"integrity matters here".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let pos = bytes.windows(9).position(|w| w == b"integrity").unwrap();
        bytes[pos] ^= 0xFF;
        let doc = ArchiveDoc::open_bytes("bad.zip".into(), bytes).unwrap();
        let report = doc.test_integrity();
        assert!(!report.is_clean());
        assert_eq!(report.failed().len(), 1);
        assert!(report.summary().contains("FAILED"));
    }

    #[test]
    fn drop_queue_dedupe_missing_and_expand() {
        let dir = tempdir("queue");
        fs::create_dir_all(dir.join("folder/sub")).unwrap();
        fs::write(dir.join("folder/a.txt"), b"aaa").unwrap();
        fs::write(dir.join("folder/sub/b.txt"), b"bbbb").unwrap();
        fs::write(dir.join("top.txt"), b"top").unwrap();
        let mut q = DropQueue::new();
        let added = q.add_paths(&[
            dir.join("folder"),
            dir.join("top.txt"),
            dir.join("folder"),
            dir.join("nope.txt"),
        ]);
        assert_eq!(added, 3);
        assert_eq!(q.ready_count(), 2);
        assert_eq!(q.items[2].state, QueueState::Missing);
        assert!(q.move_item(1, -1));
        assert_eq!(q.items[0].archive_name, "top.txt");
        assert!(q.remove(2));
        let out = dir.join("made.zip");
        let (written, warnings) = q.create_file(CreateSpec::default(), &out).unwrap();
        assert!(written > 0 && warnings.is_empty());
        let doc = ArchiveDoc::open_path(&out).unwrap();
        let names: Vec<&str> = doc.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"folder/a.txt"), "{names:?}");
        assert!(names.contains(&"folder/sub/b.txt"), "{names:?}");
        assert!(names.contains(&"top.txt"), "{names:?}");
        assert!(looks_like_archive(&out));
        assert!(!looks_like_archive(&dir.join("top.txt")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_names_and_empty_create_rejected() {
        assert!(create_archive(CreateSpec::default(), &[]).is_err());
        let dup = vec![
            CreateItem {
                archive_name: "a.txt".into(),
                data: b"1".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "a.txt".into(),
                data: b"2".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
        ];
        assert!(create_archive(CreateSpec::default(), &dup).is_err());
    }

    #[test]
    fn filter_sort_and_sample() {
        let doc = sample_archive();
        assert!(doc.display_name.contains("sample"));
        assert_eq!(doc.visible_entries("notes", SortKey::ArchiveOrder).len(), 1);
        let by_size = doc.visible_entries("", SortKey::SizeDesc);
        assert!(by_size.windows(2).all(|w| w[0].size >= w[1].size));
        assert!(doc.test_integrity().is_clean());
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(2048), "2.0 KB");
    }

    #[test]
    fn zip_dos_timestamps_populate_modified_unix() {
        // DOS fields are read UTC-naive (core's dos_datetime_to_unix
        // is unit-tested there, including invalid-field handling).
        let date = ((2024 - 1980) << 9) | (2 << 5) | 29;
        let time = (23 << 11) | (59 << 5) | 29; // 23:59:58

        // End to end: patch a created ZIP's central directory.
        let mut bytes = create_archive(
            CreateSpec {
                format: CreateFormat::Zip,
                level: CompressionLevel::Store,
            },
            &[
                CreateItem {
                    archive_name: "old.txt".into(),
                    data: b"old".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
                CreateItem {
                    archive_name: "new.txt".into(),
                    data: b"new".to_vec(),
                    is_dir: false,
                    modified_unix: None,
                },
            ],
        )
        .unwrap();
        let mut cds = Vec::new();
        let mut i = 0;
        while i + 4 <= bytes.len() {
            if &bytes[i..i + 4] == b"PK\x01\x02" {
                cds.push(i);
            }
            i += 1;
        }
        assert_eq!(cds.len(), 2);
        for (cd, (t, d)) in cds.iter().zip([(0u16, 0x0021u16), (time, date)]) {
            bytes[cd + 12..cd + 14].copy_from_slice(&t.to_le_bytes());
            bytes[cd + 14..cd + 16].copy_from_slice(&d.to_le_bytes());
        }
        let doc = ArchiveDoc::open_bytes("times.zip".into(), bytes).unwrap();
        assert_eq!(doc.entries[0].modified_unix, Some(315_532_800));
        assert_eq!(doc.entries[1].modified_unix, Some(1_709_251_198));
        let newest = doc.visible_entries("", SortKey::ModifiedDesc);
        assert_eq!(newest[0].name, "new.txt");
        assert_eq!(newest[1].name, "old.txt");
    }

    #[test]
    fn create_timestamps_roundtrip_all_formats() {
        // Fixed instants: dir, odd second, pre-1980/pre-epoch, and
        // unknown. ZIP preserves the first three exactly (UT extra
        // field) and writes the DOS epoch for unknown; TAR/TAR.GZ
        // preserve all (mtime 0 for unknown); 7z preserves all and
        // leaves unknown undefined.
        let items = vec![
            CreateItem {
                archive_name: "docs".into(),
                data: vec![],
                is_dir: true,
                modified_unix: Some(1_700_000_000),
            },
            CreateItem {
                archive_name: "docs/odd.txt".into(),
                data: b"odd second".to_vec(),
                is_dir: false,
                modified_unix: Some(1_709_251_199),
            },
            CreateItem {
                archive_name: "old.txt".into(),
                data: b"old".to_vec(),
                is_dir: false,
                modified_unix: Some(-301_233_599),
            },
            CreateItem {
                archive_name: "unknown.txt".into(),
                data: b"unknown".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
        ];
        for (format, unknown) in [
            (CreateFormat::Zip, Some(315_532_800)),
            (CreateFormat::Tar, Some(0)),
            (CreateFormat::TarGz, Some(0)),
            (CreateFormat::SevenZip, None),
        ] {
            let bytes = create_archive(
                CreateSpec {
                    format,
                    level: CompressionLevel::Normal,
                },
                &items,
            )
            .unwrap();
            let doc = ArchiveDoc::open_bytes(format!("t.{}", format.extension()), bytes).unwrap();
            let time_of = |name: &str| {
                doc.entries
                    .iter()
                    .find(|e| e.name.trim_end_matches('/') == name)
                    .unwrap_or_else(|| panic!("{format:?}: {name} listed"))
                    .modified_unix
            };
            assert_eq!(time_of("docs"), Some(1_700_000_000), "{format:?} dir");
            assert_eq!(time_of("docs/odd.txt"), Some(1_709_251_199), "{format:?}");
            assert_eq!(time_of("old.txt"), Some(-301_233_599), "{format:?}");
            assert_eq!(time_of("unknown.txt"), unknown, "{format:?} unknown");
        }
    }

    #[test]
    fn extract_restores_mtimes_all_formats() {
        // Create -> extract must land the stored times on disk:
        // nested dirs (stamped after children), odd second, 1960.
        // Unknown extracts as the format's stored placeholder
        // (ZIP DOS epoch, TAR epoch) or stays untouched (7z).
        fn mtime_of(path: &Path) -> i64 {
            let modified = fs::metadata(path).unwrap().modified().unwrap();
            match modified.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(e) => -(e.duration().as_secs() as i64),
            }
        }
        let items = vec![
            CreateItem {
                archive_name: "docs".into(),
                data: vec![],
                is_dir: true,
                modified_unix: Some(1_600_000_000),
            },
            CreateItem {
                archive_name: "docs/sub".into(),
                data: vec![],
                is_dir: true,
                modified_unix: Some(1_650_000_001),
            },
            CreateItem {
                archive_name: "docs/sub/odd.txt".into(),
                data: b"odd second".to_vec(),
                is_dir: false,
                modified_unix: Some(1_709_251_199),
            },
            CreateItem {
                archive_name: "old.txt".into(),
                data: b"old".to_vec(),
                is_dir: false,
                modified_unix: Some(-301_233_599),
            },
            CreateItem {
                archive_name: "unknown.txt".into(),
                data: b"unknown".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
        ];
        for format in [
            CreateFormat::Zip,
            CreateFormat::Tar,
            CreateFormat::TarGz,
            CreateFormat::TarXz,
            CreateFormat::SevenZip,
        ] {
            let bytes = create_archive(
                CreateSpec {
                    format,
                    level: CompressionLevel::Normal,
                },
                &items,
            )
            .unwrap();
            let doc = ArchiveDoc::open_bytes(format!("t.{}", format.extension()), bytes).unwrap();
            let dir = tempdir(&format!("extract-mtime-{}", format.extension()));
            // A pre-existing old.txt under Skip is neither written
            // nor stamped.
            fs::write(dir.join("old.txt"), b"mine").unwrap();
            fs::File::options()
                .write(true)
                .open(dir.join("old.txt"))
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))
                .unwrap();
            let report = doc.extract_all(&dir, Overwrite::Skip).unwrap();
            assert_eq!(report.skipped.len(), 1, "{format:?}");
            assert!(
                report.mtime_warnings.is_empty(),
                "{format:?}: {:?}",
                report.mtime_warnings
            );
            assert_eq!(mtime_of(&dir.join("docs")), 1_600_000_000, "{format:?} dir");
            assert_eq!(
                mtime_of(&dir.join("docs/sub")),
                1_650_000_001,
                "{format:?} sub"
            );
            assert_eq!(
                mtime_of(&dir.join("docs/sub/odd.txt")),
                1_709_251_199,
                "{format:?} odd"
            );
            assert_eq!(
                mtime_of(&dir.join("old.txt")),
                1_600_000_000,
                "{format:?} skipped"
            );
            match format {
                CreateFormat::Zip => {
                    assert_eq!(mtime_of(&dir.join("unknown.txt")), 315_532_800)
                }
                CreateFormat::Tar
                | CreateFormat::TarGz
                | CreateFormat::TarXz
                | CreateFormat::TarBz2 => {
                    assert_eq!(mtime_of(&dir.join("unknown.txt")), 0)
                }
                CreateFormat::SevenZip => {
                    assert!(mtime_of(&dir.join("unknown.txt")) > 1_700_000_000)
                }
            }
            // 2 dirs + odd (+ unknown placeholder except 7z);
            // skipped old.txt never counts.
            let expected = if format == CreateFormat::SevenZip {
                3
            } else {
                4
            };
            assert_eq!(report.mtimes_restored, expected, "{format:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn queue_expand_carries_source_mtimes() {
        // The GUI create flow and the agent create_archive share
        // DropQueue expansion: real files/dirs on disk supply
        // their mtimes (set deterministically here).
        let dir = tempdir("queue-mtime");
        let src = dir.join("proj");
        fs::create_dir_all(&src).unwrap();
        let file = src.join("a.txt");
        fs::write(&file, b"hello").unwrap();
        let t = |unix: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix);
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(t(1_709_251_199))
            .unwrap();
        // Directory handles are not portable through std (Windows
        // needs backup semantics), so the dir mtime is set and
        // asserted on Unix; the model path is the same code.
        #[cfg(unix)]
        fs::File::options()
            .read(true)
            .open(&src)
            .unwrap()
            .set_modified(t(1_700_000_000))
            .unwrap();
        let mut queue = DropQueue::new();
        queue.add_paths(std::slice::from_ref(&src));
        let (items, warnings) = queue.expand().unwrap();
        assert!(warnings.is_empty());
        let time_of = |name: &str| {
            items
                .iter()
                .find(|i| i.archive_name == name)
                .unwrap()
                .modified_unix
        };
        #[cfg(unix)]
        assert_eq!(time_of("proj"), Some(1_700_000_000));
        assert_eq!(time_of("proj/a.txt"), Some(1_709_251_199));
        // And through create_file into a ZIP listing.
        let out = dir.join("made.zip");
        queue.create_file(CreateSpec::default(), &out).unwrap();
        let doc = ArchiveDoc::open_path(&out).unwrap();
        assert_eq!(doc.entries[1].modified_unix, Some(1_709_251_199));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_format_is_honest_error() {
        let err = ArchiveDoc::open_bytes("x.bin".into(), b"not an archive".to_vec()).unwrap_err();
        assert!(matches!(err, ArchiveError::Unsupported(_)));
    }
    #[test]
    fn tar_bz2_create_round_trip_all_levels() {
        let items = vec![CreateItem {
            archive_name: "docs/readme.txt".into(),
            data: b"hello bz2 ".repeat(500),
            is_dir: false,
            modified_unix: Some(1_709_251_199),
        }];
        for level in [
            CompressionLevel::Store,
            CompressionLevel::Fast,
            CompressionLevel::Normal,
            CompressionLevel::Maximum,
        ] {
            let bytes = create_archive(
                CreateSpec {
                    format: CreateFormat::TarBz2,
                    level,
                },
                &items,
            )
            .unwrap();
            assert_eq!(&bytes[..3], b"BZh", "{level:?}");
            let doc = ArchiveDoc::open_bytes("t.tar.bz2".into(), bytes.clone()).unwrap();
            assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Bzip2));
            assert_eq!(doc.read_entry(0).unwrap(), b"hello bz2 ".repeat(500));
            assert!(doc.test_integrity().is_clean());
            assert!(bytes.len() < 2000, "compressed: {}", bytes.len());
        }
        assert_eq!(CreateFormat::TarBz2.extension(), "tar.bz2");
        assert_eq!(CreateFormat::TarXz.next(), CreateFormat::TarBz2);
    }

    #[test]
    fn tar_xz_create_round_trip_all_levels() {
        let items = vec![
            CreateItem {
                archive_name: "docs".into(),
                data: Vec::new(),
                is_dir: true,
                modified_unix: Some(1_700_000_000),
            },
            CreateItem {
                archive_name: "docs/readme.txt".into(),
                data: b"hello xz ".repeat(500),
                is_dir: false,
                modified_unix: Some(1_709_251_199),
            },
        ];
        for level in [
            CompressionLevel::Store,
            CompressionLevel::Fast,
            CompressionLevel::Normal,
            CompressionLevel::Maximum,
        ] {
            let bytes = create_archive(
                CreateSpec {
                    format: CreateFormat::TarXz,
                    level,
                },
                &items,
            )
            .unwrap();
            // Real xz magic at every level, Store included.
            assert_eq!(
                &bytes[..6],
                &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],
                "{level:?}"
            );
            let doc = ArchiveDoc::open_bytes("t.tar.xz".into(), bytes.clone()).unwrap();
            assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Xz));
            assert_eq!(doc.file_count(), 1);
            assert_eq!(doc.read_entry(1).unwrap(), b"hello xz ".repeat(500));
            assert!(doc.test_integrity().is_clean());
            if level == CompressionLevel::Normal {
                assert!(bytes.len() < 2000, "compressed: {}", bytes.len());
            }
            if level == CompressionLevel::Store {
                assert!(bytes.len() > 4500, "stored: {}", bytes.len());
            }
        }
        assert_eq!(CreateFormat::all().len(), 6);
        let mut f = CreateFormat::Zip;
        for _ in 0..6 {
            f = f.next();
        }
        assert_eq!(f, CreateFormat::Zip);
        // Prefs round-trip carries tar.xz.
        let prefs = ArchivePrefs {
            spec: CreateSpec {
                format: CreateFormat::TarXz,
                level: CompressionLevel::Maximum,
            },
            ..Default::default()
        };
        assert_eq!(parse_archive_prefs(&serialize_archive_prefs(&prefs)), prefs);
    }

    // ---- CAB / LZ4 / RPM / DEB integration (core readers,
    // app-layer ArchiveKind) ----

    fn build_cab(type_compress: u16) -> Vec<u8> {
        let files: [(&str, &[u8]); 2] = [
            ("docs\\readme.txt", b"cabinet hello\n"),
            ("top.txt", b"top\n"),
        ];
        let stream: Vec<u8> = files.iter().flat_map(|(_, d)| d.iter().copied()).collect();
        let coff_files = 36 + 8;
        let files_len: usize = files.iter().map(|(n, _)| 16 + n.len() + 1).sum();
        let data_at = coff_files + files_len;
        let total = data_at + 8 + stream.len();
        let mut out = Vec::new();
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(coff_files as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(3); // version minor
        out.push(1); // version major
        out.extend_from_slice(&1u16.to_le_bytes()); // folders
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // set id
        out.extend_from_slice(&0u16.to_le_bytes()); // cabinet index
                                                    // Folder.
        out.extend_from_slice(&(data_at as u32).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // CFDATA blocks
        out.extend_from_slice(&type_compress.to_le_bytes());
        // Files. DOS date/time: 2023-11-14 22:13:20.
        let dos_date: u16 = ((2023 - 1980) << 9) | (11 << 5) | 14;
        let dos_time: u16 = (22 << 11) | (13 << 5) | 10;
        let mut offset = 0u32;
        for (name, data) in files {
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // folder 0
            out.extend_from_slice(&dos_date.to_le_bytes());
            out.extend_from_slice(&dos_time.to_le_bytes());
            out.extend_from_slice(&0x80u16.to_le_bytes()); // UTF-8 name
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            offset += data.len() as u32;
        }
        // CFDATA (checksum 0 = not present).
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
        out.extend_from_slice(&(stream.len() as u16).to_le_bytes());
        out.extend_from_slice(&stream);
        assert_eq!(out.len(), total);
        out
    }

    fn xxh32(data: &[u8], seed: u32) -> u32 {
        const P1: u32 = 0x9E37_79B1;
        const P2: u32 = 0x85EB_CA77;
        const P3: u32 = 0xC2B2_AE3D;
        const P4: u32 = 0x27D4_EB2F;
        const P5: u32 = 0x1656_67B1;
        let mut pos = 0usize;
        let mut hash = if data.len() >= 16 {
            let mut v = [
                seed.wrapping_add(P1).wrapping_add(P2),
                seed.wrapping_add(P2),
                seed,
                seed.wrapping_sub(P1),
            ];
            while pos + 16 <= data.len() {
                for (i, acc) in v.iter_mut().enumerate() {
                    let lane =
                        u32::from_le_bytes(data[pos + i * 4..pos + i * 4 + 4].try_into().unwrap());
                    *acc = acc
                        .wrapping_add(lane.wrapping_mul(P2))
                        .rotate_left(13)
                        .wrapping_mul(P1);
                }
                pos += 16;
            }
            v[0].rotate_left(1)
                .wrapping_add(v[1].rotate_left(7))
                .wrapping_add(v[2].rotate_left(12))
                .wrapping_add(v[3].rotate_left(18))
        } else {
            seed.wrapping_add(P5)
        };
        hash = hash.wrapping_add(data.len() as u32);
        while pos + 4 <= data.len() {
            let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            hash = hash
                .wrapping_add(lane.wrapping_mul(P3))
                .rotate_left(17)
                .wrapping_mul(P4);
            pos += 4;
        }
        while pos < data.len() {
            hash = hash
                .wrapping_add((data[pos] as u32).wrapping_mul(P5))
                .rotate_left(11)
                .wrapping_mul(P1);
            pos += 1;
        }
        hash ^= hash >> 15;
        hash = hash.wrapping_mul(P2);
        hash ^= hash >> 13;
        hash = hash.wrapping_mul(P3);
        hash ^= hash >> 16;
        hash
    }

    /// LZ4 frame with stored (uncompressed) blocks: a valid
    /// stream any LZ4 reader must accept, built spec-first.
    fn build_lz4_stored(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x04, 0x22, 0x4d, 0x18];
        let descriptor = [0x60u8, 0x70u8]; // v1, block-independent; 64 KiB blocks
        out.extend_from_slice(&descriptor);
        out.push(((xxh32(&descriptor, 0) >> 8) & 0xff) as u8);
        for chunk in payload.chunks(65_536) {
            out.extend_from_slice(&((chunk.len() as u32) | 0x8000_0000).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        out
    }

    fn build_rpm() -> Vec<u8> {
        // Payload: gzip cpio (dir, file, symlink).
        let cpio = |name: &str, mode: u32, data: &[u8]| {
            let mut out = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1,
                mode,
                0,
                0,
                1,
                1_700_000_000u64,
                data.len(),
                0,
                0,
                0,
                0,
                name.len() + 1,
                0
            )
            .into_bytes();
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        };
        let mut payload = cpio("./usr/share/demo", 0o040755, &[]);
        payload.extend(cpio(
            "./usr/share/demo/hello.txt",
            0o100644,
            b"hello from an rpm payload\n",
        ));
        payload.extend(cpio("./usr/bin/demo", 0o120777, b"../share/demo/hello.txt"));
        payload.extend(cpio("TRAILER!!!", 0, &[]));
        let payload = crabby_core::tar::gzip(&payload, 0, None);

        let header = |entries: &[(u32, &str)]| {
            let mut store = Vec::new();
            let mut index = Vec::new();
            for (tag, value) in entries {
                index.extend_from_slice(&tag.to_be_bytes());
                index.extend_from_slice(&6u32.to_be_bytes()); // STRING
                index.extend_from_slice(&(store.len() as u32).to_be_bytes());
                index.extend_from_slice(&1u32.to_be_bytes());
                store.extend_from_slice(value.as_bytes());
                store.push(0);
            }
            let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(store.len() as u32).to_be_bytes());
            out.extend_from_slice(&index);
            out.extend_from_slice(&store);
            out
        };
        let mut out = Vec::new();
        out.extend_from_slice(&[0xed, 0xab, 0xee, 0xdb, 3, 0]);
        out.extend_from_slice(&0u16.to_be_bytes()); // binary package
        out.extend_from_slice(&1u16.to_be_bytes()); // arch num
        let mut name = [0u8; 66];
        name[..9].copy_from_slice(b"crabby-de");
        out.extend_from_slice(&name);
        out.extend_from_slice(&1u16.to_be_bytes()); // os num
        out.extend_from_slice(&5u16.to_be_bytes()); // signature type
        out.extend_from_slice(&[0u8; 16]);
        assert_eq!(out.len(), 96);
        let sig = header(&[]);
        out.extend_from_slice(&sig);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&header(&[
            (1000, "crabby-demo"),
            (1001, "1.2.3"),
            (1002, "4"),
            (1022, "x86_64"),
            (1004, "Demo package"),
            (1124, "cpio"),
            (1125, "gzip"),
        ]));
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn cab_lz4_rpm_deb_integration() {
        // CAB stored: backslash names normalize, read/extract/
        // integrity/convert all go through the listing.
        let doc = ArchiveDoc::open_bytes("demo.cab".into(), build_cab(0)).unwrap();
        assert_eq!(doc.format, ArchiveKind::Cab);
        assert_eq!(doc.format.label(), "CAB");
        assert_eq!(doc.entries[0].name, "docs/readme.txt");
        assert_eq!(doc.entries[0].method, "stored");
        assert_eq!(doc.entries[0].packed_size, None);
        assert_eq!(doc.read_entry(0).unwrap(), b"cabinet hello\n");
        assert!(doc.test_integrity().is_clean());
        assert!(doc.package_lines()[0].contains("stored"));
        assert_eq!(doc.probe.container, Some("Microsoft Cabinet"));
        let dir = tempdir("cab-extract");
        let report = doc.extract_all(&dir, Overwrite::Fail).unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(
            fs::read(dir.join("docs/readme.txt")).unwrap(),
            b"cabinet hello\n"
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(doc.convert_plan(None).is_ready());

        // CAB Quantum: lists only, named refusal everywhere.
        let doc = ArchiveDoc::open_bytes("demo.cab".into(), build_cab(2)).unwrap();
        assert_eq!(doc.entries[0].method, "Quantum");
        assert!(doc.entries[0].is_refused_kind());
        assert!(doc.read_entry(0).is_err());
        assert!(!doc.convert_plan(None).is_ready());
        assert!(doc.probe.warnings.iter().any(|w| w.contains("list only")));
        let dir = tempdir("cab-quantum");
        assert!(doc.extract_all(&dir, Overwrite::Fail).is_err());
        let _ = fs::remove_dir_all(&dir);

        // LZ4 single file: named from the stream name.
        let doc = ArchiveDoc::open_bytes("notes.txt.lz4".into(), build_lz4_stored(b"lz4 hello\n"))
            .unwrap();
        assert_eq!(doc.format, ArchiveKind::Lz4);
        assert_eq!(doc.entries[0].name, "notes.txt");
        assert_eq!(doc.read_entry(0).unwrap(), b"lz4 hello\n");
        assert!(doc.test_integrity().is_clean());

        // LZ4 tar-wrapping lists the tar entries.
        let tar = create_archive(
            CreateSpec {
                format: CreateFormat::Tar,
                level: CompressionLevel::Normal,
            },
            &[CreateItem {
                archive_name: "a/b.txt".into(),
                data: b"tar in lz4\n".to_vec(),
                is_dir: false,
                modified_unix: None,
            }],
        )
        .unwrap();
        let doc = ArchiveDoc::open_bytes("bundle.tar.lz4".into(), build_lz4_stored(&tar)).unwrap();
        assert_eq!(doc.entries[0].name, "a/b.txt");
        assert_eq!(doc.read_entry(0).unwrap(), b"tar in lz4\n");
        // Truncated LZ4 refuses at open, never lists empty.
        let mut truncated = build_lz4_stored(b"hello world hello");
        truncated.truncate(truncated.len() - 6);
        assert!(ArchiveDoc::open_bytes("x.lz4".into(), truncated).is_err());

        // RPM: payload listing, package lines, link refusal.
        let doc = ArchiveDoc::open_bytes("crabby-demo.rpm".into(), build_rpm()).unwrap();
        assert_eq!(doc.format, ArchiveKind::Rpm);
        let names: Vec<&str> = doc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "./usr/share/demo",
                "./usr/share/demo/hello.txt",
                "./usr/bin/demo"
            ]
        );
        assert_eq!(doc.entries[1].packed_size, None);
        assert_eq!(doc.read_entry(1).unwrap(), b"hello from an rpm payload\n");
        assert!(doc.entries[2].is_link);
        assert!(doc.read_entry(2).is_err());
        assert!(doc
            .package_lines()
            .iter()
            .any(|l| l.contains("crabby-demo-1.2.3-4.x86_64")));
        assert_eq!(doc.probe.container, Some("RPM package"));
        let dir = tempdir("rpm-extract");
        assert_eq!(
            doc.extract(&[0, 1], &dir, Overwrite::Fail)
                .unwrap()
                .written
                .len(),
            1
        );
        let _ = fs::remove_dir_all(&dir);

        // DEB: payload listing (not ar members), scripts are
        // metadata, extract/convert carry the payload tree.
        let doc = sample_deb_archive();
        assert_eq!(doc.format, ArchiveKind::Deb);
        let names: Vec<&str> = doc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "usr/share/crabby-sample/readme.txt",
                "usr/share/crabby-sample/notes.md"
            ]
        );
        assert!(doc.read_entry(0).unwrap().starts_with(b"Crabby Archive"));
        assert!(doc.test_integrity().is_clean());
        let lines = doc.package_lines().join("\n");
        assert!(lines.contains("crabby-sample 0.2.0 (amd64)"), "{lines}");
        assert!(lines.contains("postinst"), "{lines}");
        assert!(lines.contains("never executed"), "{lines}");
        assert_eq!(doc.probe.container, Some("DEB package"));
        assert!(doc
            .probe
            .warnings
            .iter()
            .any(|w| w.contains("never executed")));
        assert!(doc.convert_plan(None).is_ready());
        let dir = tempdir("deb-extract");
        assert_eq!(
            doc.extract_all(&dir, Overwrite::Fail)
                .unwrap()
                .written
                .len(),
            2
        );
        let _ = fs::remove_dir_all(&dir);

        // looks_like_archive sees all four by magic.
        let dir = tempdir("looks-like");
        for (name, bytes) in [
            ("a.cab", build_cab(0)),
            ("a.lz4", build_lz4_stored(b"x")),
            ("a.rpm", build_rpm()),
        ] {
            let path = dir.join(name);
            fs::write(&path, bytes).unwrap();
            assert!(looks_like_archive(&path), "{name}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_formats_open_list_extract() {
        // ar (plain .a shape; .deb payload listing is
        // covered by cab_lz4_rpm_deb_integration)
        let member = |name: &str, data: &[u8]| {
            let mut out = format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
                0,
                0,
                0,
                0o100644,
                data.len()
            )
            .into_bytes();
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
            out
        };
        let mut ar = b"!<arch>\n".to_vec();
        ar.extend(member("libfoo.o/", b"2.0\n"));
        ar.extend(member("control.tar.xz/", b"nested"));
        let doc = ArchiveDoc::open_bytes("libfoo.a".into(), ar).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Ar));
        assert_eq!(doc.entries[0].name, "libfoo.o");
        assert_eq!(doc.entries[0].packed_size, Some(4));
        assert_eq!(doc.read_entry(0).unwrap(), b"2.0\n");
        assert_eq!(analyze_listing(&doc.entries).nested_archives.len(), 1);
        let dir = tempdir("ar-extract");
        let report = doc.extract_all(&dir, Overwrite::Skip).unwrap();
        assert_eq!(report.written.len(), 2);
        let _ = fs::remove_dir_all(&dir);

        // cpio newc with a link: lists, link refuses extraction.
        let cpio = |name: &str, mode: u32, data: &[u8]| {
            let mut out = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1, mode, 0, 0, 1, 1_700_000_000u64, data.len(), 0, 0, 0, 0, name.len() + 1, 0
            ).into_bytes();
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        };
        let mut img = cpio("init", 0o100755, b"#!/bin/sh\n");
        img.extend(cpio("link", 0o120777, b"init"));
        img.extend(cpio("TRAILER!!!", 0, &[]));
        let doc = ArchiveDoc::open_bytes("initramfs.cpio".into(), img).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Cpio));
        assert!(doc.entries[1].is_link);
        assert!(doc.entries[1].detail.contains("link to init"));
        assert!(doc.read_entry(1).is_err());
        let dir = tempdir("cpio-extract");
        assert!(doc.extract(&[1], &dir, Overwrite::Skip).is_err());
        assert_eq!(
            doc.extract(&[0], &dir, Overwrite::Skip)
                .unwrap()
                .written
                .len(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(doc.probe.container, Some("cpio (newc)"));
    }

    #[test]
    fn filter_query_tokens() {
        let doc = sample_archive();
        let names = |q: &str| {
            doc.visible_entries(q, SortKey::ArchiveOrder)
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
        };
        assert!(!names("").is_empty());
        assert!(names("*.txt").iter().all(|n| n.ends_with(".txt")));
        assert!(!names("ext:txt").is_empty());
        assert!(names("ext:.txt type:file")
            .iter()
            .all(|n| n.ends_with(".txt")));
        assert!(names("type:dir")
            .iter()
            .all(|n| { doc.entries.iter().find(|e| &e.name == n).unwrap().is_dir }));
        assert!(names("size:>1gb").is_empty());
        assert!(!names("size:>=0").is_empty());
        // Plain substring behavior is unchanged.
        let plain = names("readme");
        assert!(plain.iter().all(|n| n.to_lowercase().contains("readme")));
        // Glob against basename and full path.
        assert!(glob_match(&"*.txt".chars().collect::<Vec<_>>(), "a/b.txt"));
        assert!(glob_match(
            &"docs/*.md".chars().collect::<Vec<_>>(),
            "docs/readme.md"
        ));
        assert!(!glob_match(
            &"docs/*.md".chars().collect::<Vec<_>>(),
            "src/readme.md"
        ));
        assert!(glob_match(
            &"file?.txt".chars().collect::<Vec<_>>(),
            "file1.txt"
        ));
        assert!(!glob_match(
            &"file?.txt".chars().collect::<Vec<_>>(),
            "file12.txt"
        ));
    }
}

#[cfg(test)]
mod agent_audit_tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cb-arca-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rar_split_volume_set_opens_reads_extracts() {
        // Spec-built RAR5 volumes (same layout core's fixtures
        // use): main header volume flags + 0-based number, file
        // headers repeating the full size/CRC per fragment with
        // split-before/after header flags, end header more flag.
        fn vint(out: &mut Vec<u8>, mut value: u64) {
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    break;
                }
            }
        }
        fn block(header_type: u64, flags: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
            let mut flags = flags;
            if !data.is_empty() {
                flags |= 0x0002; // data area present
            }
            let mut body = Vec::new();
            vint(&mut body, header_type);
            vint(&mut body, flags);
            if flags & 0x0002 != 0 {
                vint(&mut body, data.len() as u64);
            }
            body.extend_from_slice(fields);
            let mut size_and_body = Vec::new();
            vint(&mut size_and_body, body.len() as u64);
            size_and_body.extend_from_slice(&body);
            let mut out = crabby_core::crc32(&size_and_body).to_le_bytes().to_vec();
            out.extend_from_slice(&size_and_body);
            out.extend_from_slice(data);
            out
        }
        fn file(name: &str, fragment: &[u8], full: &[u8], flags: u64) -> Vec<u8> {
            let mut fields = Vec::new();
            vint(&mut fields, 0x0004); // CRC32 present
            vint(&mut fields, full.len() as u64);
            vint(&mut fields, 0o100644);
            fields.extend_from_slice(&crabby_core::crc32(full).to_le_bytes());
            vint(&mut fields, 0); // stored
            vint(&mut fields, 1); // unix host
            vint(&mut fields, name.len() as u64);
            fields.extend_from_slice(name.as_bytes());
            block(2, flags, &fields, fragment)
        }
        fn volume(number: u64, blocks: &[Vec<u8>], more: bool) -> Vec<u8> {
            let mut main = Vec::new();
            vint(&mut main, 0x0003); // volume set + number present
            vint(&mut main, number);
            let mut end = Vec::new();
            vint(&mut end, if more { 0x0003 } else { 0x0002 });
            vint(&mut end, number);
            let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
            out.extend_from_slice(&block(1, 0, &main, &[]));
            for b in blocks {
                out.extend_from_slice(b);
            }
            out.extend_from_slice(&block(5, 0, &end, &[]));
            out
        }
        let full: Vec<u8> = (0u8..=255).cycle().take(500).collect();
        let v1 = volume(
            0,
            &[file("big.bin", &full[..200], &full, 0x0010)], // split after
            true,
        );
        let v2 = volume(
            1,
            &[
                file("big.bin", &full[200..], &full, 0x0008), // split before
                file("tail.txt", b"tail", b"tail", 0),
            ],
            false,
        );
        let dir = tempdir("rar-mv");
        fs::write(dir.join("set.part1.rar"), &v1).unwrap();
        fs::write(dir.join("set.part2.rar"), &v2).unwrap();

        // Opening volume 2 loads the complete set.
        let doc = ArchiveDoc::open_path(&dir.join("set.part2.rar")).unwrap();
        assert_eq!(doc.volume_count, 2);
        assert_eq!(doc.entries.len(), 2);
        assert_eq!(doc.entries[0].name, "big.bin");
        assert_eq!(doc.entries[0].size, 500);
        assert!(doc.entries[0].split);
        assert!(!doc.probe.needs_other_volumes());
        assert!(doc.listing_summary().contains("2 volumes"));
        assert_eq!(doc.read_entry(0).unwrap(), full);
        assert_eq!(doc.read_entry(1).unwrap(), b"tail");
        assert!(doc.test_integrity().is_clean());
        let dest = dir.join("out");
        let report = doc.extract_all(&dest, Overwrite::Fail).unwrap();
        assert_eq!(report.written.len(), 2);
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), full);

        // A missing volume errors at open, naming the file.
        fs::remove_file(dir.join("set.part2.rar")).unwrap();
        match ArchiveDoc::open_path(&dir.join("set.part1.rar")) {
            Err(ArchiveError::MissingVolume(name)) => assert_eq!(name, "set.part2.rar"),
            other => panic!("expected MissingVolume, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rar_refusals_named_in_list_integrity_and_extract() {
        // Spec-built RAR5 archive (synthetic; no WinRAR/rar
        // fixture claimed): a stored entry, a solid compressed
        // entry (solid chains decode now, so it lists as a
        // plain solid entry; its packed bytes are not a valid
        // stream, so integrity/extract fail on decode) and an
        // unknown-method entry, whose refused feature must be
        // named identically in the listing detail, the
        // integrity report and the extract error. Extract
        // must write nothing (not even good.txt).
        fn vint(out: &mut Vec<u8>, mut value: u64) {
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    break;
                }
            }
        }
        fn block(header_type: u64, fields: &[u8], data: &[u8]) -> Vec<u8> {
            let flags = if data.is_empty() { 0 } else { 0x0002 };
            let mut body = Vec::new();
            vint(&mut body, header_type);
            vint(&mut body, flags);
            if flags != 0 {
                vint(&mut body, data.len() as u64);
            }
            body.extend_from_slice(fields);
            let mut size_and_body = Vec::new();
            vint(&mut size_and_body, body.len() as u64);
            size_and_body.extend_from_slice(&body);
            let mut out = crabby_core::crc32(&size_and_body).to_le_bytes().to_vec();
            out.extend_from_slice(&size_and_body);
            out.extend_from_slice(data);
            out
        }
        fn file(name: &str, data: &[u8], compression: u64) -> Vec<u8> {
            let mut fields = Vec::new();
            vint(&mut fields, 0x0004); // CRC32 present
            vint(&mut fields, data.len() as u64);
            vint(&mut fields, 0o100644);
            fields.extend_from_slice(&crabby_core::crc32(data).to_le_bytes());
            vint(&mut fields, compression);
            vint(&mut fields, 1); // unix host
            vint(&mut fields, name.len() as u64);
            fields.extend_from_slice(name.as_bytes());
            block(2, &fields, data)
        }
        let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
        bytes.extend_from_slice(&block(1, &[0], &[])); // main
        bytes.extend_from_slice(&file("good.txt", b"good", 0)); // stored
                                                                // Method 3 with the solid bit (0x40).
        bytes.extend_from_slice(&file("solid.txt", b"packed", (3 << 7) | 0x40));
        // Unknown method 6.
        bytes.extend_from_slice(&file("odd.txt", b"packed", 6 << 7));
        bytes.extend_from_slice(&block(5, &[0], &[])); // end

        let doc = ArchiveDoc::open_bytes("refuse.rar".into(), bytes).unwrap();
        assert_eq!(doc.entries.len(), 3);
        assert!(doc.entries[1].solid);
        assert!(
            doc.entries[1].detail.contains(", solid")
                && !doc.entries[1].detail.contains("lists only"),
            "{}",
            doc.entries[1].detail
        );
        assert!(
            doc.entries[2]
                .detail
                .contains("lists only: rar5 unknown compression method"),
            "{}",
            doc.entries[2].detail
        );
        assert_eq!(doc.entries[2].method, "RAR method 6");

        let report = doc.test_integrity();
        assert_eq!(report.results[0].1, EntryStatus::Ok);
        // Solid entry: attempted decode of the garbage payload
        // fails, but never with the old solid refusal.
        match &report.results[1].1 {
            EntryStatus::Failed(message) => {
                assert!(!message.contains("rar5 solid"), "{message}")
            }
            other => panic!("expected Failed decode for solid entry, got {other:?}"),
        }
        match &report.results[2].1 {
            EntryStatus::Failed(message) => {
                assert!(message.contains("unknown compression method"), "{message}")
            }
            other => panic!("expected Failed naming unknown method, got {other:?}"),
        }

        let dir = tempdir("rar-refuse");
        let dest = dir.join("out");
        let err = doc.extract_all(&dest, Overwrite::Fail).unwrap_err();
        assert!(!err.to_string().contains("rar5 solid"), "{err}");
        assert!(
            err.to_string().contains("unknown compression method")
                || err.to_string().contains("rar5"),
            "{err}"
        );
        assert!(!dest.join("good.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn doc_with(names: &[(&str, &[u8])]) -> ArchiveDoc {
        let mut w = ZipWriter::new();
        for (name, data) in names {
            w.add_file(name, data, false);
        }
        ArchiveDoc::open_bytes("t.zip".into(), w.finish()).unwrap()
    }

    #[test]
    fn extract_fail_is_preflighted_nothing_written() {
        let dir = tempdir("fail-preflight");
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("b.txt"), b"existing").unwrap();
        let doc = doc_with(&[("a.txt", b"a"), ("b.txt", b"b")]);
        assert!(doc.extract_all(&dest, Overwrite::Fail).is_err());
        // a.txt sorts/writes first in entry order: preflight must
        // have stopped it.
        assert!(!dest.join("a.txt").exists());
        assert_eq!(fs::read(dest.join("b.txt")).unwrap(), b"existing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_refuses_planted_symlink_escape() {
        let dir = tempdir("symlink");
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("evil.txt")).unwrap();
        let doc = doc_with(&[("good.txt", b"good"), ("evil.txt", b"pwned")]);
        for mode in [Overwrite::Replace, Overwrite::Skip, Overwrite::Fail] {
            assert!(doc.extract_all(&dest, mode).is_err(), "{mode:?}");
            assert_eq!(fs::read(&outside).unwrap(), b"original");
            assert!(!dest.join("good.txt").exists(), "preflight wrote a file");
        }
        // Symlinked parent directory is refused too.
        let dest2 = dir.join("out2");
        fs::create_dir_all(&dest2).unwrap();
        std::os::unix::fs::symlink(&dir, dest2.join("sub")).unwrap();
        let doc = doc_with(&[("sub/evil2.txt", b"pwned")]);
        assert!(doc.extract_all(&dest2, Overwrite::Replace).is_err());
        assert!(!dir.join("evil2.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_file_never_overwrites() {
        let dir = tempdir("create-no-overwrite");
        let src = dir.join("note.txt");
        fs::write(&src, b"hello").unwrap();
        let out = dir.join("made.zip");
        fs::write(&out, b"precious").unwrap();
        let mut queue = DropQueue::new();
        queue.add_paths(&[src]);
        assert!(queue.create_file(CreateSpec::default(), &out).is_err());
        assert_eq!(fs::read(&out).unwrap(), b"precious");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sevenzip_listing_depth_and_summary() {
        let hex = include_str!("../../core/src/sevenzip_fixture_lzma2_stored.hex");
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let data: Vec<u8> = digits
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        let doc = ArchiveDoc::open_bytes("solid.7z".into(), data).unwrap();
        assert_eq!(doc.entries.len(), 2);
        assert!(doc.entries.iter().all(|e| e.method == "LZMA2" && e.solid));
        assert!(doc.entries.iter().all(|e| e.packed_size.is_none()));
        assert!(doc.entries.iter().all(|e| e.crc32.is_some()));
        assert!(doc.entries[0].detail.contains("solid folder"));
        let summary = doc.listing_summary();
        assert!(summary.contains("7z: 2 files"), "{summary}");
        assert!(summary.contains("LZMA2 (2)"), "{summary}");
        assert!(summary.contains("2 solid"), "{summary}");
        assert!(!doc.has_encrypted());
    }

    #[test]
    fn preview_classifies_text_binary_and_dir() {
        let doc = sample_archive();
        let dir_idx = doc.entries.iter().position(|e| e.is_dir).unwrap();
        assert_eq!(
            doc.preview_entry(dir_idx, 1024).unwrap(),
            EntryPreview::Directory
        );
        let txt_idx = doc
            .entries
            .iter()
            .position(|e| e.name.ends_with("readme.txt"))
            .unwrap();
        match doc.preview_entry(txt_idx, 32).unwrap() {
            EntryPreview::Text {
                text,
                truncated,
                total_bytes,
            } => {
                assert!(text.contains("Crabby Archive sample"));
                assert!(truncated);
                assert!(total_bytes > 32);
            }
            other => panic!("expected text preview, got {other:?}"),
        }
        let bin = doc_with(&[("blob.bin", &[0u8, 1, 2, 0xff, 0xfe][..])]);
        match bin.preview_entry(0, 1024).unwrap() {
            EntryPreview::Binary {
                hex_head,
                total_bytes,
            } => {
                assert!(hex_head.starts_with("00 01 02 ff fe"), "{hex_head}");
                assert_eq!(total_bytes, 5);
            }
            other => panic!("expected binary preview, got {other:?}"),
        }
    }

    #[test]
    fn preview_refuses_huge_declared_entry_without_decoding() {
        let mut doc = doc_with(&[("big.bin", &[1u8, 2, 3][..])]);
        doc.entries[0].size = MAX_PREVIEW_ENTRY_BYTES + 1;
        match doc.preview_entry(0, 1024) {
            Err(ArchiveError::LimitExceeded(msg)) => {
                assert!(msg.contains("preview refused"), "{msg}");
                assert!(msg.contains("extract it instead"), "{msg}");
            }
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
        // At the cap boundary the preview check passes; the
        // decompression-ratio budget then refuses this lying
        // listing with its own (different) limit message.
        doc.entries[0].size = MAX_PREVIEW_ENTRY_BYTES;
        match doc.preview_entry(0, 1024) {
            Err(ArchiveError::LimitExceeded(msg)) => {
                assert!(!msg.contains("preview refused"), "{msg}")
            }
            other => panic!("expected ratio LimitExceeded, got {other:?}"),
        }
    }

    #[test]
    fn prefs_bounded_load_and_atomic_no_clobber_save() {
        let dir = tempdir("prefs-hardening");
        let path = dir.join("archive.conf");
        assert!(write_prefs_atomic_to(&path, "format=zip\n"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "format=zip\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Planted symlink is refused, target unchanged.
            let victim = dir.join("victim.txt");
            fs::write(&victim, "precious").unwrap();
            let link = dir.join("link.conf");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(!write_prefs_atomic_to(&link, "format=tar\n"));
            assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        }
        // Oversized existing prefs: load defaults, save refuses
        // and preserves the original bytes.
        let big = vec![b'x'; (MAX_PREFS_BYTES + 1) as usize];
        fs::write(&path, &big).unwrap();
        assert!(load_prefs_from(&path).load_failed);
        assert!(!write_prefs_atomic_to(&path, "format=zip\n"));
        assert_eq!(fs::read(&path).unwrap(), big);
        // Corrupt known line / invalid UTF-8: load_failed and the
        // file is preserved byte-for-byte on save attempt.
        for corrupt in [b"level=bogus\n".to_vec(), vec![0xff, 0xfe, b'\n']] {
            fs::write(&path, &corrupt).unwrap();
            let prefs = load_prefs_from(&path);
            assert!(prefs.load_failed);
            assert!(!write_prefs_atomic_to(
                &path,
                &serialize_archive_prefs(&prefs)
            ));
            assert_eq!(fs::read(&path).unwrap(), corrupt);
        }
        // Unknown future lines survive a load/save round trip.
        fs::write(&path, "level=fast\nfuture_setting=on\n").unwrap();
        let prefs = load_prefs_from(&path);
        assert!(!prefs.load_failed);
        assert!(write_prefs_atomic_to(
            &path,
            &serialize_archive_prefs(&prefs)
        ));
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("future_setting=on"));
        // Missing file: fresh defaults, save allowed.
        let missing = dir.join("missing.conf");
        assert!(!load_prefs_from(&missing).load_failed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn queue_expand_skips_fifo_without_blocking() {
        let dir = tempdir("queue-fifo");
        let fifo = dir.join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            fs::write(dir.join("real.txt"), b"real").unwrap();
            let mut queue = DropQueue::new();
            queue.add_paths(&[dir.clone()]);
            let (items, warnings) = queue.expand().unwrap();
            assert!(items.iter().any(|i| i.archive_name.ends_with("real.txt")));
            assert!(
                warnings.iter().any(|w| w.contains("special file")),
                "{warnings:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_size_lying_entry_writes_nothing() {
        // Second entry's listing lies about its decoded size:
        // the verify pass must abort before the first (good)
        // entry is written.
        let dir = tempdir("size-lying");
        let dest = dir.join("out");
        let mut doc = doc_with(&[("good.txt", b"good"), ("bad.txt", b"bad")]);
        doc.entries[1].size += 1;
        assert!(doc.extract_all(&dest, Overwrite::Replace).is_err());
        assert!(!dest.join("good.txt").exists());
        assert!(!dest.join("bad.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_test_refuses_bomb_budget_without_decoding() {
        let mut doc = doc_with(&[("bomb.bin", b"tiny")]);
        doc.entries[0].size = 500 * 1024 * 1024;
        doc.entries[0].packed_size = Some(1024);
        let report = doc.test_integrity();
        assert_eq!(report.ok_count(), 0);
        assert!(report.summary().contains("FAILED"), "{}", report.summary());
        // read_entry applies the same budget.
        assert!(doc.read_entry(0).is_err());
    }

    #[test]
    fn queue_duplicate_promoted_on_remove_and_symlink_marked() {
        let dir = tempdir("queue-promote");
        let a = dir.join("a");
        let b = dir.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("same.txt"), b"one").unwrap();
        fs::write(b.join("same.txt"), b"two").unwrap();
        let mut queue = DropQueue::new();
        queue.add_paths(&[a.join("same.txt"), b.join("same.txt")]);
        assert_eq!(queue.items[0].state, QueueState::Ready);
        assert_eq!(queue.items[1].state, QueueState::Duplicate);
        assert!(queue.remove(0));
        assert_eq!(queue.items[0].state, QueueState::Ready);
        assert_eq!(queue.ready_count(), 1);
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(a.join("same.txt"), &link).unwrap();
            queue.add_paths(&[link]);
            assert_eq!(queue.items.last().unwrap().state, QueueState::Symlink);
            assert_eq!(queue.ready_count(), 1, "symlink never counts as ready");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn convert_items() -> Vec<CreateItem> {
        vec![
            CreateItem {
                archive_name: "docs".into(),
                data: vec![],
                is_dir: true,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "docs/hello.txt".into(),
                data: b"hello crabby archive ".repeat(30),
                is_dir: false,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "data.bin".into(),
                data: (0..5000u32).map(|i| (i % 251) as u8).collect(),
                is_dir: false,
                modified_unix: None,
            },
        ]
    }

    #[test]
    fn convert_round_trips_every_writable_format() {
        // ZIP source with a dir, nested file, and mtimes.
        let mut src_items = convert_items();
        src_items[1].modified_unix = Some(1_709_251_200);
        let zip = create_archive(CreateSpec::default(), &src_items).unwrap();
        let doc = ArchiveDoc::open_bytes("src.zip".into(), zip).unwrap();
        for format in CreateFormat::all() {
            let spec = CreateSpec {
                format,
                level: CompressionLevel::Normal,
            };
            let plan = doc.convert_plan(None);
            assert!(plan.is_ready(), "{format:?}: {}", plan.summary());
            assert_eq!((plan.files, plan.directories), (2, 1));
            let (bytes, report) = doc.convert(None, spec).unwrap();
            assert_eq!(report.verified_entries, 3, "{format:?}");
            assert_eq!(report.encrypted_decrypted, 0);
            let out = ArchiveDoc::open_bytes(converted_name("src.zip", spec), bytes).unwrap();
            assert!(out.test_integrity().is_clean(), "{format:?}");
            let hello = out
                .entries
                .iter()
                .find(|e| e.name == "docs/hello.txt")
                .unwrap();
            assert_eq!(
                out.read_entry(hello.index).unwrap(),
                b"hello crabby archive ".repeat(30),
                "{format:?}"
            );
            // ZIP stores DOS time (2-second granularity, UTC-naive);
            // the chosen mtime is even so it must survive exactly
            // in every format that carries one.
            assert_eq!(hello.modified_unix, Some(1_709_251_200), "{format:?}");
        }
        // TAR.GZ at Store is a real gzip member with stored
        // DEFLATE blocks (like create), not plain TAR under
        // a .tar.gz name and not a refusal.
        let store_gz = CreateSpec {
            format: CreateFormat::TarGz,
            level: CompressionLevel::Store,
        };
        let (bytes, _) = doc.convert(None, store_gz).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
        assert_eq!(
            converted_name("a.tar.gz", CreateSpec::default()),
            "a-converted.zip"
        );
        assert_eq!(
            converted_name(
                "a.zip (sample)",
                CreateSpec {
                    format: CreateFormat::SevenZip,
                    level: CompressionLevel::Normal
                }
            ),
            "a-converted.7z"
        );
    }

    #[test]
    fn convert_selected_only_and_refusals_are_named() {
        let doc = sample_archive();
        let readme = doc
            .entries
            .iter()
            .find(|e| e.name.ends_with("readme.txt"))
            .unwrap()
            .index;
        let (bytes, report) = doc
            .convert(
                Some(&[readme, readme]),
                CreateSpec {
                    format: CreateFormat::Tar,
                    level: CompressionLevel::Normal,
                },
            )
            .unwrap();
        assert_eq!(report.files, 1);
        let out = ArchiveDoc::open_bytes("x.tar".into(), bytes).unwrap();
        assert_eq!(out.entries.len(), 1);
        // Empty selection and bogus index refuse by name.
        assert!(!doc.convert_plan(Some(&[])).is_ready());
        let plan = doc.convert_plan(Some(&[9999]));
        assert!(plan.problems.iter().any(|p| p.contains("9999")), "{plan:?}");
        // Link entries refuse, named, never silently dropped.
        let mut linked = doc_with(&[("a.txt", b"a"), ("b.txt", b"b")]);
        linked.entries[1].is_link = true;
        let plan = linked.convert_plan(None);
        assert!(
            plan.problems
                .iter()
                .any(|p| p.contains("b.txt") && p.contains("link")),
            "{plan:?}"
        );
        assert!(linked.convert(None, CreateSpec::default()).is_err());
        // Duplicate names refuse via create preflight.
        let mut dup = doc_with(&[("a.txt", b"a"), ("b.txt", b"b")]);
        dup.entries[1].name = "a.txt".into();
        assert!(!dup.convert_plan(None).is_ready());
        // Unknown encryption refuses rather than guessing.
        let mut unknown = doc_with(&[("a.txt", b"a")]);
        unknown.entries[0].encryption = Encryption::Unknown("test");
        assert!(!unknown.convert_plan(None).is_ready());
    }

    #[test]
    fn convert_encrypted_needs_password_and_output_is_plain() {
        // Same Info-ZIP ZipCrypto vector as the GUI tests
        // (password "crabby-test-password", entry stored.txt).
        const HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
        let bytes: Vec<u8> = (0..HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
            .collect();
        let doc = ArchiveDoc::open_bytes("stored.zip".into(), bytes).unwrap();
        let plan = doc.convert_plan(None);
        assert!(plan.is_ready(), "{}", plan.summary());
        assert_eq!(plan.encrypted, 1);
        assert!(plan.summary().contains("will not be encrypted"));
        // No password: password-required, nothing produced.
        let err = doc.convert(None, CreateSpec::default()).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        // Wrong password fails honestly.
        assert!(doc
            .convert_with_password(None, CreateSpec::default(), Some(b"wrong"))
            .is_err());
        let (out_bytes, report) = doc
            .convert_with_password(None, CreateSpec::default(), Some(b"crabby-test-password"))
            .unwrap();
        assert_eq!(report.encrypted_decrypted, 1);
        assert!(report
            .summary(CreateFormat::Zip)
            .contains("NOT password-protected"));
        let out = ArchiveDoc::open_bytes("stored-converted.zip".into(), out_bytes).unwrap();
        assert!(!out.has_encrypted());
        assert_eq!(
            out.read_entry(0).unwrap(),
            b"stored entry contents 12345\n".to_vec()
        );
    }

    #[test]
    fn convert_to_file_never_overwrites() {
        let dir = tempdir("convert-file");
        let src = dir.join("src.zip");
        let zip = create_archive(CreateSpec::default(), &convert_items()).unwrap();
        fs::write(&src, &zip).unwrap();
        let doc = ArchiveDoc::open_path(&src).unwrap();
        let out = dir.join("src-converted.tar.xz");
        let spec = CreateSpec {
            format: CreateFormat::TarXz,
            level: CompressionLevel::Normal,
        };
        let report = doc.convert_to_file(None, spec, &out, None).unwrap();
        assert_eq!(report.verified_entries, 3);
        assert!(ArchiveDoc::open_path(&out)
            .unwrap()
            .test_integrity()
            .is_clean());
        // Second run refuses; first output untouched.
        let before = fs::read(&out).unwrap();
        assert!(doc.convert_to_file(None, spec, &out, None).is_err());
        assert_eq!(fs::read(&out).unwrap(), before);
        // Converting onto its own source refuses; source intact.
        assert!(doc.convert_to_file(None, spec, &src, None).is_err());
        assert_eq!(fs::read(&src).unwrap(), zip);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Hand-crafted tar with arbitrary typeflags/modes (the
    /// writer only emits files/dirs/symlinks).
    fn crafted_tar(entries: &[(&str, u8, u32, &str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, typeflag, mode, link, data) in entries {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
            h[156] = *typeflag;
            h[157..157 + link.len()].copy_from_slice(link.as_bytes());
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            for b in &mut h[148..156] {
                *b = b' ';
            }
            let sum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn tar_link_and_special_entries_list_and_refuse() {
        // Regression (Leap-5 audit): tar kind was dropped by the
        // format-neutral listing, so symlink/hardlink/device/fifo
        // entries listed as ordinary empty files and extraction
        // wrote regular files instead of refusing.
        let tar = crafted_tar(&[
            ("real.txt", b'0', 0o644, "", b"data"),
            ("sym", b'2', 0o777, "/etc/passwd", b""),
            ("hard", b'1', 0o644, "real.txt", b""),
            ("chr", b'3', 0o644, "", b""),
            ("blk", b'4', 0o644, "", b""),
            ("pipe", b'6', 0o644, "", b""),
            ("mystery", b'Z', 0o644, "", b""),
        ]);
        for (label, bytes) in [
            ("tar", tar.clone()),
            ("tar.gz", gzip_level(&tar, 0, None, 6)),
        ] {
            let doc = ArchiveDoc::open_bytes(format!("x.{label}"), bytes).unwrap();
            assert_eq!(doc.entries.len(), 7, "{label}");
            assert!(doc.entries[1].is_link && doc.entries[2].is_link, "{label}");
            assert_eq!(doc.entries[3].special, Some("character device"), "{label}");
            assert_eq!(doc.entries[4].special, Some("block device"), "{label}");
            assert_eq!(doc.entries[5].special, Some("fifo"), "{label}");
            assert_eq!(doc.entries[6].special, Some("special file"), "{label}");
            let health = analyze_listing(&doc.entries);
            assert_eq!((health.links, health.special), (2, 4), "{label}");
            assert!(!health.is_clean(), "{label}");
            // Read/extract/convert refuse the refused kinds; the
            // real file alone still extracts.
            assert!(doc.read_entry(1).is_err(), "{label}");
            assert!(doc.read_entry(5).is_err(), "{label}");
            let dir = tempdir("tar-special");
            let dest = dir.join("out");
            assert!(doc.extract_all(&dest, Overwrite::Fail).is_err(), "{label}");
            assert!(!dest.join("sym").exists(), "{label}: nothing written");
            assert!(!doc.convert_plan(None).is_ready(), "{label}");
            let report = doc.extract(&[0], &dest, Overwrite::Fail).unwrap();
            assert_eq!(report.written.len(), 1, "{label}");
            assert_eq!(fs::read(dest.join("real.txt")).unwrap(), b"data");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn link_target_classification_is_lexical_and_kind_aware() {
        use LinkEscape::*;
        let sym = Some("symlink");
        let hard = Some("hardlink");
        assert_eq!(classify_link_target("a", sym, "/etc/passwd"), Absolute);
        assert_eq!(classify_link_target("a", sym, "C:\\evil"), Absolute);
        assert_eq!(
            classify_link_target("a", sym, "\\\\server\\share"),
            Absolute
        );
        assert_eq!(classify_link_target("a", sym, "../outside"), Escapes);
        assert_eq!(classify_link_target("a/b/link", sym, "../../etc"), Internal);
        assert_eq!(
            classify_link_target("a/b/link", sym, "../../../etc"),
            Escapes
        );
        assert_eq!(classify_link_target("a/link", sym, "..\\..\\etc"), Escapes);
        assert_eq!(
            classify_link_target("a/link", sym, "../sibling.txt"),
            Internal
        );
        assert_eq!(classify_link_target("a/link", sym, "sub/../file"), Internal);
        // Hardlink targets resolve from the extraction root,
        // not the entry's directory: same target, other verdict.
        assert_eq!(
            classify_link_target("a/b/hard", hard, "../outside"),
            Escapes
        );
        assert_eq!(classify_link_target("a/b/hard", hard, "real.txt"), Internal);
        assert_eq!(classify_link_target("a", sym, ""), Unknown);
        assert!(Absolute.escapes() && Escapes.escapes());
        assert!(!Internal.escapes() && !Unknown.escapes());
    }

    #[test]
    fn tar_link_variants_refuse_everywhere_with_named_target() {
        // Absolute, escaping, internal, and hardlink targets:
        // all refused on read/preview/extract/convert (internal
        // links can chain out through another link), each
        // refusal naming kind, target, and escape class.
        let tar = crafted_tar(&[
            ("real.txt", b'0', 0o644, "", b"data"),
            ("abs", b'2', 0o777, "/etc/passwd", b""),
            ("esc", b'2', 0o777, "../../etc/passwd", b""),
            ("inner", b'2', 0o777, "real.txt", b""),
            ("hard-out", b'1', 0o644, "../outside.txt", b""),
            ("hard-in", b'1', 0o644, "real.txt", b""),
            ("abs/through.txt", b'0', 0o644, "", b"pwned"),
        ]);
        let doc = ArchiveDoc::open_bytes("links.tar".into(), tar).unwrap();
        let kinds: Vec<_> = doc
            .entries
            .iter()
            .map(|e| (e.link_kind, e.link_escape()))
            .collect();
        assert_eq!(kinds[1], (Some("symlink"), Some(LinkEscape::Absolute)));
        assert_eq!(kinds[2], (Some("symlink"), Some(LinkEscape::Escapes)));
        assert_eq!(kinds[3], (Some("symlink"), Some(LinkEscape::Internal)));
        assert_eq!(kinds[4], (Some("hardlink"), Some(LinkEscape::Escapes)));
        assert_eq!(kinds[5], (Some("hardlink"), Some(LinkEscape::Internal)));
        assert_eq!(doc.entries[1].link_target.as_deref(), Some("/etc/passwd"));
        let health = analyze_listing(&doc.entries);
        assert_eq!(health.links, 5);
        assert_eq!(health.escaping_links, vec!["abs", "esc", "hard-out"]);
        for index in 1..=5 {
            let err = doc.read_entry(index).unwrap_err().to_string();
            assert!(err.contains("links are never"), "{index}: {err}");
            assert!(doc.preview_entry(index, 64).is_err(), "{index}");
            assert!(!doc.convert_plan(Some(&[index])).is_ready(), "{index}");
        }
        let err = doc.read_entry(1).unwrap_err().to_string();
        assert!(err.contains("symlink entry to /etc/passwd"), "{err}");
        assert!(err.contains("absolute target"), "{err}");
        // Extracting everything, or the through-link file
        // together with its link, writes nothing. The file
        // alone extracts as a real directory + file (the link
        // entry is not created), never through a symlink.
        let dir = tempdir("tar-links");
        let dest = dir.join("out");
        assert!(doc.extract_all(&dest, Overwrite::Fail).is_err());
        assert!(doc.extract(&[1, 6], &dest, Overwrite::Fail).is_err());
        assert!(!dest.join("abs").exists(), "nothing written");
        let report = doc.extract(&[6], &dest, Overwrite::Fail).unwrap();
        assert_eq!(report.written.len(), 1);
        assert!(dest.join("abs").is_dir());
        assert!(!fs::symlink_metadata(dest.join("abs"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(dest.join("abs/through.txt")).unwrap(), b"pwned");
        // Integrity test reports links skipped, never OK.
        let integrity = doc.test_integrity();
        assert_eq!(
            integrity
                .results
                .iter()
                .filter(|(_, st)| *st == EntryStatus::LinkSkipped)
                .count(),
            5
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_case_collision_refused_and_duplicate_dirs_deduped() {
        // Case-colliding destinations would silently replace each
        // other on Windows/default-macOS filesystems.
        let items = vec![
            CreateItem {
                archive_name: "Docs/Readme.txt".into(),
                data: b"one".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
            CreateItem {
                archive_name: "docs/README.txt".into(),
                data: b"two".to_vec(),
                is_dir: false,
                modified_unix: None,
            },
        ];
        // create_archive refuses these, so build via the raw writer.
        let mut w = ZipWriter::new();
        for item in &items {
            w.add_file(&item.archive_name, &item.data, false);
        }
        let doc = ArchiveDoc::open_bytes("case.zip".into(), w.finish()).unwrap();
        let dir = tempdir("case-collision");
        let dest = dir.join("out");
        let err = doc.extract_all(&dest, Overwrite::Fail).unwrap_err();
        assert!(err.to_string().contains("case-insensitive"), "{err}");
        assert!(!dest.join("Docs/Readme.txt").exists());
        // Repeated directory entries (common in tar) dedupe.
        let tar = crafted_tar(&[
            ("d/", b'5', 0o755, "", b""),
            ("d/", b'5', 0o755, "", b""),
            ("d/f.txt", b'0', 0o644, "", b"x"),
        ]);
        let doc = ArchiveDoc::open_bytes("dup.tar".into(), tar).unwrap();
        let report = doc.extract_all(&dest, Overwrite::Fail).unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(fs::read(dest.join("d/f.txt")).unwrap(), b"x");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_never_applies_setuid_or_stored_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tar = crafted_tar(&[("suid.bin", b'0', 0o4755, "", b"#!/bin/true\n")]);
        let doc = ArchiveDoc::open_bytes("suid.tar".into(), tar).unwrap();
        assert!(
            doc.entries[0].detail.contains("setuid"),
            "{}",
            doc.entries[0].detail
        );
        let dir = tempdir("suid");
        let dest = dir.join("out");
        doc.extract_all(&dest, Overwrite::Fail).unwrap();
        let mode = fs::metadata(dest.join("suid.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o6000,
            0,
            "setuid/setgid must never be applied: {mode:o}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ratio_bound_is_identical_across_listing_read_extract_convert() {
        // One bound, every path: the helper listing health uses
        // must agree with core's budget (read/extract/test) on
        // both sides of the 16 MiB allowance and the 100:1 line.
        let mib = 1024 * 1024;
        for (size, packed) in [
            (16 * mib, 1),
            (16 * mib + 1, 1),
            (20_000_000, 200_000),
            (20_000_001, 200_000),
            (20 * mib, 0),
            (1024, 1),
            (64 * mib, 64 * mib),
        ] {
            let budget_refuses = ExtractionBudget::default()
                .check_single(size, Some(packed))
                .is_err();
            assert_eq!(
                ratio_budget_refuses(size, Some(packed)),
                budget_refuses,
                "size {size} packed {packed}"
            );
        }
        assert!(
            !ratio_budget_refuses(20 * mib, None),
            "solid: whole-archive judged"
        );
    }

    #[test]
    fn convert_plan_refuses_per_entry_bomb_laundered_by_stored_neighbour() {
        // >100:1 entry past the allowance beside a 2 MiB stored
        // file: the whole-archive ratio passes (~9:1), so only
        // the per-entry budget can refuse — and the plan must
        // say so up front instead of convert failing mid-decode.
        let mut w = ZipWriter::new();
        w.add_file("bomb.bin", &vec![0u8; 17 * 1024 * 1024], true);
        w.add_file("stored.bin", &vec![7u8; 2 * 1024 * 1024], false);
        let doc = ArchiveDoc::open_bytes("launder.zip".into(), w.finish()).unwrap();
        assert!(ratio_budget_refuses(
            doc.entries[0].size,
            doc.entries[0].packed_size
        ));
        let plan = doc.convert_plan(None);
        assert!(!plan.is_ready(), "{}", plan.summary());
        assert!(
            plan.problems.iter().any(|p| p.contains("ratio")),
            "{:?}",
            plan.problems
        );
        // Read and extract refuse the same entry on the same bound.
        assert!(doc.read_entry(0).is_err());
        let dir = tempdir("convert-bomb");
        assert!(doc
            .extract(&[0], &dir.join("out"), Overwrite::Fail)
            .is_err());
        assert!(!dir.join("out/bomb.bin").exists());
        // The stored neighbour alone converts fine.
        assert!(doc.convert_plan(Some(&[1])).is_ready());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_rolls_back_created_files_on_write_failure() {
        // Second entry's file name exceeds the filesystem's
        // component limit, so its write fails mid-pass
        // (preflight cannot see it; permission-based failures
        // do not reproduce as root); the first entry's newly
        // created file/dir must be rolled back.
        let mut w = ZipWriter::new();
        w.add_file("newdir/first.txt", b"first", false);
        w.add_file(&"x".repeat(300), b"second", false);
        let doc = ArchiveDoc::open_bytes("rollback.zip".into(), w.finish()).unwrap();
        let dir = tempdir("rollback");
        let dest = dir.join("out");
        assert!(doc.extract_all(&dest, Overwrite::Replace).is_err());
        assert!(
            !dest.join("newdir/first.txt").exists(),
            "created file rolled back"
        );
        assert!(!dest.join("newdir").exists(), "created dir rolled back");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_preflight_refuses_hardlinked_and_nonregular_destinations() {
        // Core's contained write refuses these at write time;
        // preflight must refuse the whole extraction before an
        // earlier entry is written (rollback cannot restore a
        // replaced file, so late refusal is not equivalent).
        let dir = tempdir("hardlink-dest");
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        fs::hard_link(&outside, dest.join("evil.txt")).unwrap();
        let doc = doc_with(&[("good.txt", b"good"), ("evil.txt", b"pwned")]);
        for mode in [Overwrite::Replace, Overwrite::Fail] {
            let err = doc.extract_all(&dest, mode).unwrap_err().to_string();
            assert!(err.contains("hardlinked"), "{mode:?}: {err}");
            assert_eq!(fs::read(&outside).unwrap(), b"original");
            assert!(!dest.join("good.txt").exists(), "preflight wrote a file");
        }
        // Skip never writes, so it skips the hardlinked file
        // and extracts the rest.
        let report = doc.extract_all(&dest, Overwrite::Skip).unwrap();
        assert_eq!(report.written.len(), 1);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(fs::read(&outside).unwrap(), b"original");
        // Non-regular destination (unix socket): same preflight.
        let dest2 = dir.join("out2");
        fs::create_dir_all(&dest2).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(dest2.join("evil.txt")).unwrap();
        let err = doc
            .extract_all(&dest2, Overwrite::Replace)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(!dest2.join("good.txt").exists(), "preflight wrote a file");
        // Existing regular file as a destination parent:
        // preflight, not a mid-write failure.
        let dest3 = dir.join("out3");
        fs::create_dir_all(&dest3).unwrap();
        fs::write(dest3.join("blocker"), b"pre-existing").unwrap();
        let doc = doc_with(&[("good.txt", b"good"), ("blocker/second.txt", b"second")]);
        let err = doc
            .extract_all(&dest3, Overwrite::Replace)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a directory"), "{err}");
        assert!(!dest3.join("good.txt").exists(), "preflight wrote a file");
        assert_eq!(fs::read(dest3.join("blocker")).unwrap(), b"pre-existing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_refuses_symlink_chains_and_internal_symlink_destinations() {
        // Strictness is uniform: a chain link->link->outside
        // and a link whose target is inside the destination
        // are both refused in every overwrite mode, so no
        // extraction ever writes through a pre-existing link.
        let dir = tempdir("symlink-chain");
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("hop2")).unwrap();
        std::os::unix::fs::symlink(dest.join("hop2"), dest.join("evil.txt")).unwrap();
        fs::write(dest.join("real.txt"), b"real").unwrap();
        std::os::unix::fs::symlink(dest.join("real.txt"), dest.join("inner.txt")).unwrap();
        let doc = doc_with(&[
            ("good.txt", b"good"),
            ("evil.txt", b"pwned"),
            ("inner.txt", b"pwned"),
        ]);
        for mode in [Overwrite::Replace, Overwrite::Skip, Overwrite::Fail] {
            assert!(doc.extract_all(&dest, mode).is_err(), "{mode:?}");
            assert_eq!(fs::read(&outside).unwrap(), b"original");
            assert_eq!(fs::read(dest.join("real.txt")).unwrap(), b"real");
            assert!(!dest.join("good.txt").exists(), "preflight wrote a file");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod chunk4_lib_tests {
    use super::*;

    fn file(name: &str, data: &[u8]) -> CreateItem {
        CreateItem {
            archive_name: name.into(),
            data: data.to_vec(),
            is_dir: false,
            modified_unix: None,
        }
    }

    #[test]
    fn targz_store_is_real_gzip_not_plain_tar() {
        let bytes = create_archive(
            CreateSpec {
                format: CreateFormat::TarGz,
                level: CompressionLevel::Store,
            },
            &[file("a.txt", b"stored but gzipped")],
        )
        .unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "gzip magic");
        let doc = ArchiveDoc::open_bytes("x.tar.gz".into(), bytes).unwrap();
        assert_eq!(doc.format, ArchiveKind::Core(ArchiveFormat::Gzip));
        assert_eq!(doc.read_entry(0).unwrap(), b"stored but gzipped");
    }

    #[test]
    fn integrity_skipped_is_not_clean() {
        // Tar with a symlink: integrity skips it, so the report
        // must not claim clean.
        let mut tar = Vec::new();
        let block = |name: &str, typeflag: u8, link: &str| {
            let mut b = vec![0u8; 512];
            b[..name.len()].copy_from_slice(name.as_bytes());
            b[124..136].copy_from_slice(b"00000000000\0");
            b[156] = typeflag;
            b[157..157 + link.len()].copy_from_slice(link.as_bytes());
            b[257..263].copy_from_slice(b"ustar\0");
            for i in 148..156 {
                b[i] = b' ';
            }
            let sum: u64 = b.iter().map(|&x| x as u64).sum();
            b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            b
        };
        tar.extend(block("a.txt", b'0', ""));
        tar.extend(block("link", b'2', "a.txt"));
        tar.extend_from_slice(&[0u8; 1024]);
        let doc = ArchiveDoc::open_bytes("x.tar".into(), tar).unwrap();
        let report = doc.test_integrity();
        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.skipped_count(), 1);
        assert!(!report.is_clean());
        assert!(report.summary().contains("not tested"));
    }

    #[test]
    fn zip_forged_cd_size_encryption_unknown() {
        let mut bytes = create_archive(CreateSpec::default(), &[file("a.txt", b"hi")]).unwrap();
        let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes.clone()).unwrap();
        assert_eq!(doc.entries[0].encryption, Encryption::No);
        let eocd = bytes.len() - 22;
        bytes[eocd + 12..eocd + 16].copy_from_slice(&4u32.to_le_bytes());
        // Core may refuse the forged directory outright; if
        // it lists, the flags come from that same directory
        // core walked (so No is read, not guessed), while
        // the probe still reports the directory extent as
        // unwalkable/unknown.
        if let Ok(doc) = ArchiveDoc::open_bytes("x.zip".into(), bytes) {
            assert_eq!(doc.entries[0].encryption, Encryption::No);
            assert_eq!(
                doc.probe.zip.as_ref().and_then(|z| z.encrypted_entries),
                None
            );
        }
    }

    #[test]
    fn prefs_strict_recent_and_serialize_injection() {
        assert!(parse_archive_prefs("recent=/a.zip\nrecent=/a.zip\n").load_failed);
        let many: String = (0..11).map(|i| format!("recent=/x{i}.zip\n")).collect();
        assert!(parse_archive_prefs(&many).load_failed);
        // Public fields cannot inject known settings via
        // unknown_lines or poison the next load via recents.
        let mut prefs = ArchivePrefs::default();
        prefs.unknown_lines = vec![
            "format=tar".into(),
            "future=on".into(),
            "bad\u{7}line=x".into(),
        ];
        prefs.recent = vec![
            PathBuf::from("/tmp/has\ttab.zip"),
            PathBuf::from("/tmp/ok.zip"),
        ];
        let text = serialize_archive_prefs(&prefs);
        assert!(!text.contains("format=tar"), "{text}");
        assert!(text.contains("future=on"));
        let round = parse_archive_prefs(&text);
        assert!(!round.load_failed, "{text}");
        assert_eq!(round.recent, vec![PathBuf::from("/tmp/ok.zip")]);
    }

    #[test]
    fn extract_file_is_parent_case_insensitive_refused() {
        let bytes = create_archive(
            CreateSpec::default(),
            &[file("Docs", b"file"), file("docs/a.txt", b"child")],
        );
        // Create itself may refuse the case collision; either
        // way the shape never extracts.
        match bytes {
            Err(_) => {}
            Ok(bytes) => {
                let doc = ArchiveDoc::open_bytes("x.zip".into(), bytes).unwrap();
                let dir = std::env::temp_dir()
                    .join(format!("crabby-archive-chunk4-{}", std::process::id()));
                let _ = fs::remove_dir_all(&dir);
                assert!(doc.extract_all(&dir, Overwrite::Replace).is_err());
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }

    // The output path may come from the environment. Never delete or reuse
    // an existing path, even an empty directory or a symlink. Creating just
    // the final component also requires the caller to choose an existing parent.
    fn create_interop_output_dir(out_dir: &Path) -> std::io::Result<()> {
        fs::create_dir(out_dir)
    }

    #[test]
    fn interop_output_dir_refuses_existing_paths() {
        let root = std::env::temp_dir().join(format!(
            "crabby-interop-825-existing-{}",
            std::process::id()
        ));
        create_interop_output_dir(&root).unwrap();
        let directory = root.join("fixtures");
        create_interop_output_dir(&directory).unwrap();
        assert!(create_interop_output_dir(&directory).is_err());
        let sentinel = directory.join("keep.txt");
        fs::write(&sentinel, b"keep me").unwrap();
        assert!(create_interop_output_dir(&directory).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep me");
        let regular_file = root.join("regular-file");
        fs::write(&regular_file, b"keep file").unwrap();
        assert!(create_interop_output_dir(&regular_file).is_err());
        assert_eq!(fs::read(&regular_file).unwrap(), b"keep file");
        assert!(create_interop_output_dir(&root.join("missing/child")).is_err());
        assert!(!root.join("missing").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn interop_output_dir_refuses_symlinks() {
        let root =
            std::env::temp_dir().join(format!("crabby-interop-825-symlink-{}", std::process::id()));
        create_interop_output_dir(&root).unwrap();
        let target = root.join("target");
        create_interop_output_dir(&target).unwrap();
        fs::write(target.join("keep.txt"), b"keep target").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(create_interop_output_dir(&link).is_err());
        assert_eq!(fs::read_link(&link).unwrap(), target);
        assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"keep target");
        let missing = root.join("missing");
        let dangling = root.join("dangling");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        assert!(create_interop_output_dir(&dangling).is_err());
        assert_eq!(fs::read_link(&dangling).unwrap(), missing);
        assert!(!missing.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[ignore = "emits tar.bz2/bz2/7z fixtures for external third-party extractor verification (#825)"]
    fn emit_interop_fixtures_tar_bz2_and_7z() {
        fn seeded_bytes(len: usize, mut state: u64) -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                // Deterministic SplitMix64 step (no wall-clock, no external crates).
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                out.push((z & 0xff) as u8);
            }
            out
        }

        let out_dir = std::env::var_os("CRABBY_INTEROP_OUT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("crabby-interop-825"));
        create_interop_output_dir(&out_dir).unwrap_or_else(|err| {
            panic!(
                "cannot create fixture output directory {}: {err}; choose a new path with an existing parent",
                out_dir.display()
            )
        });
        fs::create_dir_all(out_dir.join("expected/empty_dir")).unwrap();
        fs::create_dir_all(out_dir.join("expected/docs")).unwrap();
        fs::create_dir_all(out_dir.join("expected/bin")).unwrap();

        let unicode_name = "docs/café-日本語.txt";
        let unicode_data = "Crabby interop fixture — café 日本語 🚀\n"
            .as_bytes()
            .to_vec();
        let big_name = "bin/seeded-1m.bin";
        let big_data = seeded_bytes(1_048_576, 0xc8ab_b782_5000_0001);
        // The seeded random file is intentionally hard to compress. Add a
        // repeated payload so the Normal 7z writer exercises real LZMA rather
        // than legitimately falling back to Copy for incompressible bytes.
        let repeat_name = "bin/repeated.bin";
        let repeat_data = b"Crabby archive repeated payload\n".repeat(8192);
        let mtime = Some(1_700_000_000);

        fs::write(out_dir.join("expected").join(unicode_name), &unicode_data).unwrap();
        fs::write(out_dir.join("expected").join(big_name), &big_data).unwrap();
        fs::write(out_dir.join("expected").join(repeat_name), &repeat_data).unwrap();

        let items = vec![
            CreateItem {
                archive_name: "empty_dir".into(),
                data: Vec::new(),
                is_dir: true,
                modified_unix: mtime,
            },
            CreateItem {
                archive_name: unicode_name.into(),
                data: unicode_data,
                is_dir: false,
                modified_unix: mtime,
            },
            CreateItem {
                archive_name: big_name.into(),
                data: big_data.clone(),
                is_dir: false,
                modified_unix: mtime,
            },
            CreateItem {
                archive_name: repeat_name.into(),
                data: repeat_data,
                is_dir: false,
                modified_unix: mtime,
            },
        ];

        for (file_name, format, level) in [
            (
                "fixture-normal.tar.bz2",
                CreateFormat::TarBz2,
                CompressionLevel::Normal,
            ),
            (
                "fixture-max.tar.bz2",
                CreateFormat::TarBz2,
                CompressionLevel::Maximum,
            ),
            (
                "fixture-copy.7z",
                CreateFormat::SevenZip,
                CompressionLevel::Store,
            ),
            (
                "fixture-lzma.7z",
                CreateFormat::SevenZip,
                CompressionLevel::Normal,
            ),
        ] {
            let archive = create_archive(CreateSpec { format, level }, &items).unwrap();
            let doc = ArchiveDoc::open_bytes(file_name.into(), archive.clone()).unwrap();
            assert!(doc.test_integrity().is_clean(), "{file_name}");
            if format == CreateFormat::SevenZip {
                // The external verifier checks the same intended method with
                // 7-Zip; keep accidental Copy fallback visible here as well.
                let expected_method = if level == CompressionLevel::Store {
                    "Copy"
                } else {
                    "LZMA"
                };
                for entry in doc.entries.iter().filter(|entry| !entry.is_dir) {
                    assert_eq!(entry.method, expected_method, "{file_name}: {}", entry.name);
                }
            }
            fs::write(out_dir.join(file_name), &archive).unwrap();
        }

        let raw_bz2 = bzip2_write::encode_bzip2(&big_data, 6);
        assert_eq!(&raw_bz2[..3], b"BZh");
        fs::write(out_dir.join("seeded-1m.bin.bz2"), &raw_bz2).unwrap();
        eprintln!("wrote interop fixtures to {}", out_dir.display());
    }
}
