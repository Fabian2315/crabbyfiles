//! Full Properties dialog: General / Permissions / Hashes / Details /
//! Metadata / Customize tabs for the current selection (Alt+Enter or
//! context menu).
//!
//! - General: icon, editable name (rename on Apply), type, location,
//!   size / size-on-disk (folder totals computed on a background
//!   thread), created/modified/accessed dates, link target, and
//!   Hidden / Read-only attribute checkboxes.
//! - Permissions: Unix owner/group names (parsed from /etc/passwd and
//!   /etc/group), rwx checkboxes for owner/group/others plus
//!   setuid/setgid/sticky, an editable octal mode field kept in sync
//!   with the checkboxes, symbolic mode, effective-access summary via
//!   `access(2)`. Multi-selections show the aggregate state per bit
//!   (all/some/none, indeterminate rendering for "some"); toggling a
//!   bit forces it for every readable item while untouched bits keep
//!   each item's own value, and an octal entry applies one mode to
//!   all items (labelled as such). Apply goes through the core
//!   permissions API (validated, per-item read back, one undo step
//!   for the whole batch); partial failures and bits the kernel
//!   drops are reported per count, never silently claimed, and
//!   unreadable items are skipped and counted. On Windows:
//!   file-attribute checkboxes applied with `SetFileAttributesW`
//!   for single items, plus an NTFS DACL editor (allow/deny
//!   entries, rights presets, a special-permissions panel with
//!   per-right checkboxes and generic-mapping display, inheritance
//!   flags, protected-DACL toggle) over the core `ntfs_acl` model:
//!   validated before
//!   Apply, written via `SetNamedSecurityInfoW`, read back after,
//!   inherited entries shown disabled. Multi-selections show the
//!   aggregate attributes disabled and ACL editing explained as
//!   single-item. On other platforms the ACL surface is an
//!   explained disabled state (the headless `properties-ntfs-acl`
//!   scene renders it with clearly-labelled sample entries);
//!   Unix keeps its mode grid and a Windows-only ACL note.
//! - Hashes: SHA-256 (core) and MD5 (streaming implementation below)
//!   computed on a background thread with progress + cancel, copy
//!   buttons, and a verify field that checks a pasted digest.
//! - Details: embedded metadata from the core preview parsers
//!   (EXIF/ID3/FLAC/PDF), MIME guess, and library tags/rating/label.
//! - Metadata: editable embedded tags (ID3v2/FLAC/PNG/JPEG via the
//!   core properties model), batch edits with counted failures,
//!   preserve-modified toggle, confirmation-gated personal-info
//!   strip, and copy-properties-as-text. Only fields the user
//!   actually edited become tag edits, so a blank field in a
//!   multi-selection never mass-removes a tag by accident; an
//!   edited-to-empty field removes that tag.
//! - Customize: single-folder `desktop.ini` / `.directory`
//!   customization (display name, info tip, icon reference, folder
//!   type) over core `folder_custom`: read merged, written back
//!   merge-preservingly to `desktop.ini` on Apply. Resource
//!   references (`@shell32.dll,-21779`) are shown verbatim and only
//!   replaced when the user actually edits the field; icon files
//!   are classified, never loaded. Multi-selections and files get
//!   an explained disabled state.
//!
//! Pending edits (name, mode, attributes) apply together via the
//! Apply button or Enter; Esc discards them. Std-only throughout.

use crate::*;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

pub(crate) const PROP_TABS: [&str; 6] = [
    "prop.tab_general",
    "prop.tab_permissions",
    "prop.tab_hashes",
    "prop.tab_details",
    "prop.tab_metadata",
    "prop.tab_customize",
];

/// Customize-tab fields in order: display name, info tip, icon
/// reference (`path,index`), folder type.
pub(crate) const PROP_CUST_FIELDS: [&str; 4] = [
    "prop.cust_display_name",
    "prop.cust_info_tip",
    "prop.cust_icon",
    "prop.cust_folder_type",
];

/// Stored text for a display string field: the literal text, or
/// the verbatim `@module,id` resource reference (shown, never
/// resolved, and only replaced on an actual user edit).
fn cust_display_text(value: &Option<crabby_core::folder_custom::DisplayText>) -> String {
    use crabby_core::folder_custom::DisplayText;
    match value {
        Some(DisplayText::Plain(text)) => text.clone(),
        Some(DisplayText::Resource { module, id }) => format!("@{module},{id}"),
        None => String::new(),
    }
}

/// Field texts for a customization snapshot, in
/// `PROP_CUST_FIELDS` order.
fn cust_field_texts(custom: &crabby_core::folder_custom::FolderCustomization) -> Vec<String> {
    vec![
        cust_display_text(&custom.display_name),
        cust_display_text(&custom.info_tip),
        custom
            .icon
            .as_ref()
            .map(|icon| icon.raw.clone())
            .unwrap_or_default(),
        custom.folder_type.clone().unwrap_or_default(),
    ]
}

/// Embedded-tag fields in Metadata-tab order.
pub(crate) const PROP_TAG_FIELDS: [crabby_core::TagField; 8] = [
    crabby_core::TagField::Title,
    crabby_core::TagField::Artist,
    crabby_core::TagField::Album,
    crabby_core::TagField::Year,
    crabby_core::TagField::Track,
    crabby_core::TagField::Genre,
    crabby_core::TagField::Composer,
    crabby_core::TagField::Comment,
];

pub(crate) fn prop_tag_label(field: crabby_core::TagField) -> String {
    i18n::t(match field {
        crabby_core::TagField::Title => "prop.tag_title",
        crabby_core::TagField::Artist => "prop.tag_artist",
        crabby_core::TagField::Album => "prop.tag_album",
        crabby_core::TagField::Year => "prop.tag_year",
        crabby_core::TagField::Track => "prop.tag_track",
        crabby_core::TagField::Genre => "prop.tag_genre",
        crabby_core::TagField::Composer => "prop.tag_composer",
        crabby_core::TagField::Comment => "prop.tag_comment",
    })
}

// ---------------------------------------------------------------------------
// Streaming MD5 (RFC 1321). Core's SMB module has a one-shot MD5; the
// hash tab needs a streaming hasher for large files.
// ---------------------------------------------------------------------------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub(crate) struct Md5 {
    state: [u32; 4],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Md5 {
    pub(crate) fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) =
            (self.state[0], self.state[1], self.state[2], self.state[3]);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(MD5_K[i])
                    .wrapping_add(m[g])
                    .rotate_left(MD5_S[i]),
            );
            a = tmp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffer_len != 56 {
            self.update(&[0]);
        }
        // Length bytes go through the block machinery directly so
        // total_len bookkeeping is not disturbed.
        self.buffer[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.buffer;
        self.compress(&block);
        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Small pure helpers (unit-tested)
// ---------------------------------------------------------------------------

/// Parse an /etc/passwd- or /etc/group-style file into id -> name.
/// Lines are `name:passwd:id:...`; malformed lines are skipped.
pub(crate) fn parse_id_names(text: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split(':');
        let (Some(name), Some(_), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(id) = id.trim().parse::<u32>() {
            out.entry(id).or_insert_with(|| name.to_string());
        }
    }
    out
}

/// `2026-12-13 02:20 UTC` from Unix seconds (no tz database in std;
/// labelled UTC honestly).
pub(crate) fn format_datetime_utc(unix: i64) -> String {
    if unix <= 0 {
        return "—".to_string();
    }
    let secs = unix.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02} UTC",
        crabby_core::entry::format_date(unix),
        secs / 3600,
        (secs % 3600) / 60
    )
}

pub(crate) fn mime_guess(extension: &str, is_dir: bool) -> &'static str {
    if is_dir {
        return "inode/directory";
    }
    // One registry for the whole Explorer (core open_with):
    // Properties, the open-with chooser, and the open policy
    // must never disagree about what a type is.
    crabby_core::mime_for_extension(extension).unwrap_or("application/octet-stream")
}

/// Does a pasted digest match either computed hash? Whitespace and
/// case are ignored; `None` when there is nothing to compare yet.
pub(crate) fn verify_digest(input: &str, sha256: &str, md5: &str) -> Option<bool> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    if cleaned.is_empty() || (sha256.is_empty() && md5.is_empty()) {
        return None;
    }
    Some(cleaned == sha256 || cleaned == md5)
}

// ---------------------------------------------------------------------------
// Filesystem snapshot + background work
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub(crate) struct Stats {
    pub size: u64,
    pub on_disk: u64,
    pub files: u64,
    pub folders: u64,
}

fn on_disk_of(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // st_blocks is in 512-byte units on Linux and the BSDs.
        return meta.blocks().saturating_mul(512);
    }
    #[cfg(not(unix))]
    {
        // No cluster-size query in std; round up to a typical 4 KiB
        // cluster as an approximation (labelled as such in the UI).
        meta.len().div_ceil(4096) * 4096
    }
}

/// Recursive totals for one path (symlinks counted, not followed).
pub(crate) fn compute_stats(path: &Path) -> Stats {
    let mut stats = Stats::default();
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return stats;
    };
    if !meta.is_dir() {
        stats.size = meta.len();
        stats.on_disk = on_disk_of(&meta);
        stats.files = 1;
        return stats;
    }
    stats.folders = 1;
    stats.on_disk = on_disk_of(&meta);
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in read.flatten() {
            let Ok(m) = item.metadata() else { continue };
            stats.on_disk = stats.on_disk.saturating_add(on_disk_of(&m));
            if m.is_dir() && !m.file_type().is_symlink() {
                stats.folders += 1;
                stack.push(item.path());
            } else {
                stats.files += 1;
                stats.size = stats.size.saturating_add(m.len());
            }
        }
    }
    stats
}

pub(crate) enum HashMsg {
    Progress(u64),
    Done { sha256: String, md5: String },
    Error(String),
    Cancelled,
}

fn hash_file(
    path: &Path,
    cancel: &AtomicBool,
    tx: &Sender<HashMsg>,
) -> Result<(String, String), String> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut sha = crabby_core::Sha256::new();
    let mut md5 = Md5::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    let mut reported: u64 = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
        done += n as u64;
        if done - reported >= 4 * 1024 * 1024 {
            reported = done;
            let _ = tx.send(HashMsg::Progress(done));
        }
    }
    let _ = tx.send(HashMsg::Progress(done));
    Ok((hex(&sha.finalize()), hex(&md5.finalize())))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashState {
    Idle,
    Running,
    Done,
    Failed,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct PropertiesDlg {
    pub paths: Vec<PathBuf>,
    pub path: PathBuf,
    pub tab: usize,
    pub name_field: TextField,
    pub orig_name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub link_target: Option<PathBuf>,
    pub kind_label: String,
    pub extension: String,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    /// Folder/multi totals arrive asynchronously; single files are
    /// filled in synchronously at open.
    pub stats: Option<Stats>,
    pub stats_rx: Option<Receiver<Stats>>,
    /// Pending Unix mode (permissions + read-only checkbox share it).
    /// `None` on non-Unix platforms, and on Unix when the mode could
    /// not be read; the checkboxes are disabled then, not fake-live.
    pub mode: Option<u32>,
    pub orig_mode: Option<u32>,
    /// Multi-selection modes aligned with `paths` (`None` =
    /// unreadable item, skipped on Apply and counted in the UI).
    /// Empty for single items, which use `mode`/`orig_mode`.
    pub multi_orig_modes: Vec<Option<u32>>,
    /// Pending tri-state edits: bits forced on/off for every
    /// readable item. Untouched bits keep each item's own value.
    pub multi_set_bits: u32,
    pub multi_clear_bits: u32,
    /// Pending octal entry: one mode to apply to all readable
    /// items, replacing the tri-state edits.
    pub multi_octal_override: Option<u32>,
    /// Every selected item is a folder (Search vs Execute label).
    pub multi_all_dirs: bool,
    /// Owners/groups differ across the selection.
    pub multi_owners_vary: bool,
    pub multi_groups_vary: bool,
    /// At least one selected item is owned by someone else.
    pub multi_not_owner: bool,
    /// Editable octal rendering of `mode`, synced both ways.
    pub mode_field: TextField,
    pub mode_field_focused: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub owner_name: Option<String>,
    pub group_name: Option<String>,
    pub can_read: bool,
    pub can_write: bool,
    pub can_execute: bool,
    /// Pending Windows attributes (FILE_ATTRIBUTE_* bits). For a
    /// multi-selection this is the AND across items and
    /// `win_attrs_any` the OR, so the tab can render the aggregate
    /// (disabled) instead of the first item's attributes.
    pub win_attrs: u32,
    pub orig_win_attrs: u32,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub win_attrs_any: u32,
    /// NTFS DACL snapshot (single item, Windows; sample data only
    /// in the headless preview scene elsewhere). `None` when not
    /// read / not applicable; `acl_read_error` says why.
    pub acl: Option<crabby_core::Dacl>,
    pub orig_acl: Option<crabby_core::Dacl>,
    pub acl_selected: usize,
    pub acl_read_error: Option<String>,
    /// Headless-scene sample surface: rendered disabled with an
    /// explanation, never dirty, never applied.
    pub acl_preview: bool,
    pub acl_principal_field: TextField,
    pub acl_principal_focused: bool,
    /// Special-permissions panel over the selected entry: checkbox
    /// toggles mutate the pending DACL immediately (like the preset
    /// cycle), so dialog Apply writes and Close/Esc discards.
    pub acl_special_open: bool,
    /// Focused checkbox index into `SPECIFIC_RIGHTS` (keyboard).
    pub acl_special_focus: usize,
    pub hash_state: HashState,
    pub hash_done_bytes: u64,
    pub sha256: String,
    pub md5: String,
    pub hash_error: String,
    pub hash_rx: Option<Receiver<HashMsg>>,
    pub hash_cancel: Option<Arc<AtomicBool>>,
    pub verify_field: TextField,
    pub details_kind: String,
    pub details: Vec<(String, String)>,
    pub details_scroll: f32,
    pub status: String,
    // Metadata tab (embedded tags).
    pub tag_fields: Vec<TextField>,
    /// Values loaded at open (single item; empty for multi).
    pub tag_orig: Vec<String>,
    /// Per-field "user edited this" flags: only edited fields
    /// become tag edits on Apply.
    pub tag_edited: Vec<bool>,
    pub tag_focus: usize,
    /// Embedded format label, or empty when unsupported/multi.
    pub tag_format: String,
    pub tag_preserve_modified: bool,
    pub tag_strip_confirm: bool,
    // Customize tab (folder customization).
    /// Merged snapshot read at open (single folder only).
    pub cust: Option<crabby_core::folder_custom::FolderCustomization>,
    pub cust_fields: Vec<TextField>,
    pub cust_orig: Vec<String>,
    /// Per-field "user edited this" flags, like the tag fields:
    /// untouched fields (incl. resource references) never write.
    pub cust_edited: Vec<bool>,
    pub cust_focus: usize,
}

impl PropertiesDlg {
    pub fn single(&self) -> bool {
        self.paths.len() == 1
    }
    pub fn name_dirty(&self) -> bool {
        self.single() && self.name_field.text().trim() != self.orig_name
    }
    pub fn mode_dirty(&self) -> bool {
        if self.single() {
            self.mode != self.orig_mode
        } else {
            self.multi_pending_modes() != self.multi_orig_modes
        }
    }
    /// Pending per-item modes for a multi-selection, aligned with
    /// `paths`. Unreadable items stay `None` (skipped on Apply).
    pub fn multi_pending_modes(&self) -> Vec<Option<u32>> {
        self.multi_orig_modes
            .iter()
            .map(|orig| {
                orig.map(|mode| match self.multi_octal_override {
                    Some(uniform) => uniform,
                    None => crabby_core::apply_bit_masks(
                        mode,
                        self.multi_set_bits,
                        self.multi_clear_bits,
                    ),
                })
            })
            .collect()
    }
    /// Aggregate of the original (on-disk) multi-selection modes.
    pub fn multi_orig_aggregate(&self) -> crabby_core::ModeAggregate {
        crabby_core::aggregate_modes(&self.multi_orig_modes)
    }
    /// Aggregate of the pending multi-selection modes (what the
    /// tri-state checkboxes render).
    pub fn multi_pending_aggregate(&self) -> crabby_core::ModeAggregate {
        crabby_core::aggregate_modes(&self.multi_pending_modes())
    }
    pub fn attrs_dirty(&self) -> bool {
        self.win_attrs != self.orig_win_attrs
    }
    pub fn acl_dirty(&self) -> bool {
        !self.acl_preview && self.acl.is_some() && self.acl != self.orig_acl
    }
    /// First validation error in the pending DACL, if any. Errors
    /// block Apply (like invalid octal); warnings render inline.
    pub fn acl_error(&self) -> Option<String> {
        self.acl.as_ref().and_then(|dacl| {
            dacl.validate(self.is_dir)
                .into_iter()
                .find(|issue| issue.severity == crabby_core::IssueSeverity::Error)
                .map(|issue| issue.message)
        })
    }
    pub fn acl_warning(&self) -> Option<String> {
        self.acl.as_ref().and_then(|dacl| {
            dacl.validate(self.is_dir)
                .into_iter()
                .find(|issue| issue.severity == crabby_core::IssueSeverity::Warning)
                .map(|issue| issue.message)
        })
    }
    /// Whether ACL editing controls are live: a DACL was read for
    /// a single item and this is not the disabled sample preview.
    /// (On non-Windows the DACL is only ever sample data, so this
    /// is false there by construction.)
    pub fn acl_editable(&self) -> bool {
        !self.acl_preview && self.single() && self.acl.is_some()
    }
    fn acl_selected_entry(&self) -> Option<&crabby_core::AceEntry> {
        self.acl.as_ref()?.entries.get(self.acl_selected)
    }
    /// Add the principal typed in the field (account name resolved
    /// on Windows, SID string anywhere) as an explicit Allow /
    /// Read & execute entry, inheriting to files+folders for a
    /// folder. Merging duplicates is the core model's job.
    pub fn acl_add_principal(&mut self) -> Result<(), String> {
        if !self.acl_editable() {
            return Err(i18n::t("prop.acl_windows_only"));
        }
        let name = self.acl_principal_field.text().trim().to_string();
        if name.is_empty() {
            return Err(i18n::t("prop.acl_principal_ph"));
        }
        let sid = crabby_core::resolve_principal(&name).map_err(|e| e.to_string())?;
        let flags = if self.is_dir {
            crabby_core::ntfs_acl::OBJECT_INHERIT | crabby_core::ntfs_acl::CONTAINER_INHERIT
        } else {
            0
        };
        let entry = crabby_core::AceEntry::new(
            sid,
            crabby_core::AceKind::Allow,
            crabby_core::RightsPreset::ReadAndExecute.mask(),
            flags,
        );
        let dacl = self.acl.as_mut().expect("acl_editable checked");
        self.acl_selected = dacl.add_entry(entry).map_err(|e| e.to_string())?;
        self.acl_principal_field.set_text("");
        Ok(())
    }
    pub fn acl_remove_selected(&mut self) {
        if !self.acl_editable() {
            return;
        }
        if let Some(dacl) = &mut self.acl {
            if dacl.remove_entry(self.acl_selected).is_ok() {
                self.acl_special_open = false;
                self.acl_selected = self.acl_selected.min(dacl.entries.len().saturating_sub(1));
            }
        }
    }
    pub fn acl_cycle_kind(&mut self) {
        self.acl_update_selected(|entry| {
            entry.kind = match entry.kind {
                crabby_core::AceKind::Allow => crabby_core::AceKind::Deny,
                crabby_core::AceKind::Deny => crabby_core::AceKind::Allow,
            };
        });
    }
    pub fn acl_cycle_rights(&mut self) {
        self.acl_update_selected(|entry| {
            entry.rights = crabby_core::RightsPreset::of(entry.rights).next().mask();
        });
    }
    /// Cycle inheritance for a folder entry: files+folders ->
    /// folders only -> files only -> inherit-only -> none -> back.
    /// No-op for files, where inheritance flags are invalid.
    pub fn acl_cycle_inheritance(&mut self) {
        if !self.is_dir {
            return;
        }
        use crabby_core::ntfs_acl::{CONTAINER_INHERIT, INHERIT_ONLY, OBJECT_INHERIT};
        self.acl_update_selected(|entry| {
            entry.flags = match entry.flags {
                f if f == OBJECT_INHERIT | CONTAINER_INHERIT => CONTAINER_INHERIT,
                CONTAINER_INHERIT => OBJECT_INHERIT,
                OBJECT_INHERIT => OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY,
                f if f == OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY => 0,
                _ => OBJECT_INHERIT | CONTAINER_INHERIT,
            };
        });
    }
    fn acl_update_selected(&mut self, change: impl FnOnce(&mut crabby_core::AceEntry)) {
        if !self.acl_editable() {
            return;
        }
        if let Some(dacl) = &mut self.acl {
            if let Ok(index) = dacl.update_entry(self.acl_selected, change) {
                self.acl_selected = index;
            }
        }
    }
    pub fn acl_toggle_protected(&mut self) {
        if !self.acl_editable() {
            return;
        }
        if let Some(dacl) = &mut self.acl {
            dacl.protected = !dacl.protected;
            // A protected DACL is a present DACL by definition.
            dacl.present = true;
        }
    }
    /// Open the special-permissions panel for the selected entry.
    /// Inherited entries open read-only (checkboxes disabled);
    /// the sample preview never opens it interactively.
    pub fn acl_open_special(&mut self) {
        if self.acl_editable() && self.acl_selected_entry().is_some() {
            self.acl_special_open = true;
            self.acl_special_focus = 0;
            self.acl_principal_focused = false;
        }
    }
    pub fn acl_close_special(&mut self) {
        self.acl_special_open = false;
    }
    /// Toggle one specific right on the selected entry. Refused
    /// (inert) for inherited entries and in the sample preview,
    /// via the core model's edit rules.
    pub fn acl_toggle_special(&mut self, index: usize) {
        if !self.acl_editable() {
            return;
        }
        let Some(right) = crabby_core::SPECIFIC_RIGHTS.get(index) else {
            return;
        };
        let bit = right.bit;
        if let Some(dacl) = &mut self.acl {
            if let Ok(selected) = dacl.toggle_entry_right(self.acl_selected, bit) {
                self.acl_selected = selected;
                self.acl_special_focus = index;
            }
        }
    }
    /// Move checkbox focus in the 2-column x 7-row grid (column-
    /// major, matching the draw order).
    pub fn acl_special_move(&mut self, dx: i32, dy: i32) {
        let col = (self.acl_special_focus / 7) as i32;
        let row = (self.acl_special_focus % 7) as i32;
        let col = (col + dx).clamp(0, 1);
        let row = (row + dy).clamp(0, 6);
        self.acl_special_focus = (col * 7 + row) as usize;
    }
    pub fn tag_dirty(&self) -> bool {
        self.tag_edited.iter().any(|e| *e)
    }
    /// Tag edits the user actually made: edited non-empty sets,
    /// edited empty removes. Untouched fields never appear.
    pub fn pending_tag_edits(&self) -> Vec<crabby_core::TagEdit> {
        let mut edits = Vec::new();
        for (i, field) in PROP_TAG_FIELDS.iter().enumerate() {
            if self.tag_edited.get(i).copied().unwrap_or(false) {
                let value = self
                    .tag_fields
                    .get(i)
                    .map(|f| f.text().trim().to_string())
                    .unwrap_or_default();
                if value.is_empty() {
                    edits.push(crabby_core::TagEdit::remove(*field));
                } else {
                    edits.push(crabby_core::TagEdit::set(*field, value));
                }
            }
        }
        edits
    }
    pub fn cust_dirty(&self) -> bool {
        self.cust_edited.iter().any(|e| *e)
    }
    /// Customize editing is live only for a single folder whose
    /// customization could be read.
    pub fn cust_editable(&self) -> bool {
        self.single() && self.is_dir && self.cust.is_some()
    }
    /// The `desktop.ini` edit for the fields the user actually
    /// edited: edited-empty removes the key, edited text sets
    /// it. `Ok(None)` when nothing was edited. Icon and folder
    /// type are validated here so Apply can refuse before any
    /// other pending edit runs.
    pub fn pending_cust_edit(
        &self,
    ) -> Result<Option<crabby_core::folder_custom::CustomizationEdit>, String> {
        if !self.cust_dirty() {
            return Ok(None);
        }
        let value = |i: usize| -> Option<Option<String>> {
            if !self.cust_edited.get(i).copied().unwrap_or(false) {
                return None;
            }
            let text = self
                .cust_fields
                .get(i)
                .map(|f| f.text().trim().to_string())
                .unwrap_or_default();
            Some(if text.is_empty() { None } else { Some(text) })
        };
        let mut edit = crabby_core::folder_custom::CustomizationEdit {
            display_name: value(0),
            info_tip: value(1),
            ..Default::default()
        };
        if let Some(icon) = value(2) {
            edit.icon = Some(match icon {
                None => None,
                Some(text) => {
                    let parsed = crabby_core::folder_custom::parse_icon_resource(&text, false)
                        .ok_or_else(|| i18n::t("prop.cust_icon_invalid"))?;
                    if parsed.path.contains(',') || parsed.path.chars().any(|c| c.is_control()) {
                        return Err(i18n::t("prop.cust_icon_invalid"));
                    }
                    Some((parsed.path, parsed.index))
                }
            });
        }
        if let Some(folder_type) = value(3) {
            if let Some(token) = &folder_type {
                let valid = token.chars().count() <= 64
                    && token
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '));
                if !valid {
                    return Err(i18n::tf(
                        "prop.cust_failed",
                        &[("error", &format!("folder type {token:?} is not a token"))],
                    ));
                }
            }
            edit.folder_type = Some(folder_type);
        }
        Ok(Some(edit))
    }
    /// Restore-defaults: clear every Customize field (marked
    /// edited, so Apply removes the keys; Esc still discards).
    pub fn cust_restore_defaults(&mut self) {
        if !self.cust_editable() {
            return;
        }
        for (field, edited) in self.cust_fields.iter_mut().zip(self.cust_edited.iter_mut()) {
            if !field.text().trim().is_empty() {
                field.set_text("");
                *edited = true;
            }
        }
    }
    pub fn dirty(&self) -> bool {
        self.name_dirty()
            || self.mode_dirty()
            || self.attrs_dirty()
            || self.acl_dirty()
            || self.tag_dirty()
            || self.cust_dirty()
    }
    /// Hidden state as currently edited (dotfile name on Unix,
    /// FILE_ATTRIBUTE_HIDDEN on Windows).
    pub fn hidden(&self) -> bool {
        #[cfg(windows)]
        {
            return self.win_attrs & 0x2 != 0;
        }
        #[cfg(not(windows))]
        {
            let name = self.name_field.text().trim();
            name.starts_with('.') && name.len() > 1
        }
    }
    /// Whether permission editing is actually available (a mode
    /// was read on a Unix platform; for a multi-selection, at
    /// least one item was readable).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn mode_editable(&self) -> bool {
        cfg!(unix)
            && if self.single() {
                self.mode.is_some()
            } else {
                self.multi_orig_modes.iter().any(|m| m.is_some())
            }
    }
    /// Rewrite the octal field from the pending mode. A mixed
    /// multi-selection has no one octal mode, so the field is
    /// emptied and its placeholder says "mixed"; typing a mode
    /// there applies it to all items (the label says so).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn sync_mode_field(&mut self) {
        let text = if self.single() {
            self.mode.map(|m| format!("{m:04o}")).unwrap_or_default()
        } else {
            match self.multi_pending_aggregate().uniform {
                Some(mode) => format!("{mode:04o}"),
                None => String::new(),
            }
        };
        if self.mode_field.text() != text {
            self.mode_field.set_text(text);
        }
    }
    /// Toggle one permission bit (checkbox / read-only) and keep
    /// the octal field in sync. No-op when no mode was read.
    ///
    /// Multi-selection cycle per bit: mixed -> set for all ->
    /// clear for all -> back to the original mix; a uniform bit
    /// simply flips for all items. With an octal override pending
    /// the bit flips inside that uniform mode.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn toggle_mode_bit(&mut self, bit: u32) {
        let bit = bit & crabby_core::MODE_MASK;
        if bit == 0 {
            return;
        }
        if self.single() {
            if let Some(mode) = &mut self.mode {
                *mode ^= bit;
                self.sync_mode_field();
            }
            return;
        }
        if !self.mode_editable() {
            return;
        }
        if let Some(uniform) = self.multi_octal_override {
            self.multi_octal_override = Some(uniform ^ bit);
            self.sync_mode_field();
            return;
        }
        use crabby_core::BitState;
        let orig = self.multi_orig_aggregate().bit_state(bit);
        let pending = self.multi_pending_aggregate().bit_state(bit);
        match (orig, pending) {
            // Mixed -> set for all.
            (_, BitState::Some) => {
                self.multi_set_bits |= bit;
                self.multi_clear_bits &= !bit;
            }
            // Forced on over a mix -> clear for all; uniform on
            // (original or restored) -> clear for all.
            (BitState::Some, BitState::All) | (BitState::All, BitState::All) => {
                self.multi_set_bits &= !bit;
                self.multi_clear_bits |= bit;
            }
            // Forced on over uniform off -> back to original.
            (BitState::None, BitState::All) => {
                self.multi_set_bits &= !bit;
            }
            // Forced off over a mix -> restore the mix; forced
            // off over uniform on -> back to original.
            (BitState::Some, BitState::None) | (BitState::All, BitState::None) => {
                self.multi_clear_bits &= !bit;
            }
            // Uniform off -> set for all.
            (BitState::None, BitState::None) => {
                self.multi_set_bits |= bit;
                self.multi_clear_bits &= !bit;
            }
        }
        self.sync_mode_field();
    }
    /// The octal field holds text that is not a valid mode. The
    /// pending mode keeps its last valid value; Apply is blocked
    /// until the field is fixed so a half-typed mode is never
    /// silently applied as something else. An empty field is an
    /// error for a single item (it had a mode) but not for a
    /// mixed multi-selection, where empty means "no uniform mode
    /// entered".
    pub fn octal_error(&self) -> bool {
        if self.single() {
            self.mode.is_some() && crabby_core::parse_octal_mode(self.mode_field.text()).is_err()
        } else {
            self.mode_editable()
                && !self.mode_field.text().trim().is_empty()
                && crabby_core::parse_octal_mode(self.mode_field.text()).is_err()
        }
    }
    /// Fold the octal field text into the pending mode after an
    /// edit. Invalid intermediate text leaves the mode untouched.
    /// For a multi-selection a valid entry becomes the
    /// apply-to-all override (replacing tri-state edits); clearing
    /// the field drops the override back to the checkbox state.
    pub fn apply_mode_field_text(&mut self) {
        if self.single() {
            if self.mode.is_some() {
                if let Ok(mode) = crabby_core::parse_octal_mode(self.mode_field.text()) {
                    self.mode = Some(mode);
                }
            }
            return;
        }
        if !self.mode_editable() {
            return;
        }
        if self.mode_field.text().trim().is_empty() {
            self.multi_octal_override = None;
        } else if let Ok(mode) = crabby_core::parse_octal_mode(self.mode_field.text()) {
            self.multi_octal_override = Some(mode);
            self.multi_set_bits = 0;
            self.multi_clear_bits = 0;
        }
    }
    pub fn read_only(&self) -> bool {
        #[cfg(windows)]
        {
            return self.win_attrs & 0x1 != 0;
        }
        #[cfg(not(windows))]
        {
            self.mode.map(|m| m & 0o200 == 0).unwrap_or(false)
        }
    }
}

fn time_unix(t: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    t.ok().and_then(|t| {
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64)
    })
}

#[cfg(unix)]
fn effective_access(path: &Path) -> (bool, bool, bool) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn access(path: *const std::ffi::c_char, mode: std::ffi::c_int) -> std::ffi::c_int;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return (false, false, false);
    };
    unsafe {
        (
            access(cpath.as_ptr(), 4) == 0,
            access(cpath.as_ptr(), 2) == 0,
            access(cpath.as_ptr(), 1) == 0,
        )
    }
}
#[cfg(not(unix))]
fn effective_access(_path: &Path) -> (bool, bool, bool) {
    (true, true, false)
}

impl App {
    pub(crate) fn show_properties(&mut self) {
        let entries = self.selected_entries();
        if entries.is_empty() {
            self.tab().status = i18n::t("prop.select_item");
            return;
        }
        let paths: Vec<PathBuf> = entries.iter().map(|e| e.path.clone()).collect();
        self.open_properties(paths, 0);
    }

    pub(crate) fn open_properties(&mut self, paths: Vec<PathBuf>, tab: usize) {
        let Some(path) = paths.first().cloned() else {
            return;
        };
        let single = paths.len() == 1;
        let entry = Entry::from_path(&path).ok();
        let meta = std::fs::symlink_metadata(&path).ok();
        // Permissions/owner describe the target for symlinks (chmod
        // follows links too); everything else uses the link itself.
        let target_meta = std::fs::metadata(&path).ok();
        #[cfg(unix)]
        let perm_meta = target_meta.as_ref().or(meta.as_ref());
        #[cfg(not(unix))]
        let _ = &target_meta;

        let orig_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let mut name_field = TextField::new(ui::WidgetId(40), &i18n::t("common.name"));
        name_field.set_text(orig_name.clone());

        let is_dir = entry.as_ref().map(|e| e.is_dir).unwrap_or(false);
        let is_symlink = meta
            .as_ref()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let kind_label = if !single {
            let folders = paths.iter().filter(|p| p.is_dir()).count();
            i18n::tf(
                "prop.items_breakdown",
                &[
                    ("count", &i18n::fmt_int(paths.len() as i64)),
                    ("folders", &i18n::fmt_int(folders as i64)),
                    ("files", &i18n::fmt_int((paths.len() - folders) as i64)),
                ],
            )
        } else {
            entry
                .as_ref()
                .map(|e| {
                    if e.extension.is_empty() {
                        i18n::kind_label(e.kind)
                    } else {
                        format!("{} (.{})", i18n::kind_label(e.kind), e.extension)
                    }
                })
                .unwrap_or_else(|| i18n::t("common.unknown"))
        };

        // Stats: single file synchronously, folder/multi in background.
        let (stats, stats_rx) = if single && !is_dir {
            (Some(compute_stats(&path)), None)
        } else {
            let (tx, rx) = std::sync::mpsc::channel();
            let roots = paths.clone();
            std::thread::spawn(move || {
                let mut total = Stats::default();
                for root in &roots {
                    let s = compute_stats(root);
                    total.size = total.size.saturating_add(s.size);
                    total.on_disk = total.on_disk.saturating_add(s.on_disk);
                    total.files += s.files;
                    total.folders += s.folders;
                }
                let _ = tx.send(total);
            });
            (None, Some(rx))
        };

        // Owner/group per item (target metadata for symlinks, like
        // chmod). A multi-selection shows the common owner/group,
        // or "Various" when they differ.
        #[cfg(unix)]
        let (uid, gid, multi_owners_vary, multi_groups_vary, multi_not_owner) = {
            use std::os::unix::fs::MetadataExt;
            let mut uids: Vec<u32> = Vec::new();
            let mut gids: Vec<u32> = Vec::new();
            for p in &paths {
                let m = std::fs::metadata(p)
                    .or_else(|_| std::fs::symlink_metadata(p))
                    .ok();
                if let Some(m) = m {
                    uids.push(m.uid());
                    gids.push(m.gid());
                }
            }
            let common = |ids: &[u32]| -> Option<u32> {
                match ids.first() {
                    Some(first) if ids.iter().all(|id| id == first) => Some(*first),
                    _ => None,
                }
            };
            let me = current_uid().unwrap_or(u32::MAX);
            (
                if single {
                    perm_meta.map(|m| m.uid())
                } else {
                    common(&uids)
                },
                if single {
                    perm_meta.map(|m| m.gid())
                } else {
                    common(&gids)
                },
                !single && common(&uids).is_none() && !uids.is_empty(),
                !single && common(&gids).is_none() && !gids.is_empty(),
                !single && me != 0 && uids.iter().any(|u| *u != me),
            )
        };
        #[cfg(not(unix))]
        let (uid, gid, multi_owners_vary, multi_groups_vary, multi_not_owner): (
            Option<u32>,
            Option<u32>,
            bool,
            bool,
            bool,
        ) = (None, None, false, false, false);
        // Modes via the core API (follows symlinks, like chmod).
        // An unreadable mode stays `None` per item so the tab can
        // disable/skip it instead of showing a fake 0000.
        let all_modes: Vec<Option<u32>> = paths
            .iter()
            .map(|p| crabby_core::unix_mode(p).ok().flatten())
            .collect();
        let mode = if single { all_modes[0] } else { None };
        let multi_orig_modes: Vec<Option<u32>> = if single {
            Vec::new()
        } else {
            all_modes.clone()
        };
        let multi_all_dirs = !single && paths.iter().all(|p| p.is_dir());
        let mut mode_field = TextField::new(
            ui::WidgetId(42),
            if single {
                "0755".to_string()
            } else {
                i18n::t("prop.octal_mixed_ph")
            },
        );
        if let Some(m) = mode {
            mode_field.set_text(format!("{m:04o}"));
        } else if !single {
            // Uniform multi-selection starts with its octal mode.
            if let Some(m) = crabby_core::aggregate_modes(&multi_orig_modes).uniform {
                mode_field.set_text(format!("{m:04o}"));
            }
        }

        // Windows attributes: single item as-is; multi-selection
        // aggregates AND/OR for the disabled aggregate rendering.
        #[cfg(windows)]
        let (win_attrs, win_attrs_any) = {
            use std::os::windows::fs::MetadataExt;
            let mut all = u32::MAX;
            let mut any = 0u32;
            for p in &paths {
                let attrs = std::fs::symlink_metadata(p)
                    .map(|m| m.file_attributes())
                    .unwrap_or(0);
                all &= attrs;
                any |= attrs;
            }
            if single {
                (any, any)
            } else {
                (all, any)
            }
        };
        #[cfg(not(windows))]
        let (win_attrs, win_attrs_any) = (0u32, 0u32);

        // NTFS DACL: single item on Windows only. A read failure
        // (including unmodelled ACE types) disables the editor
        // with the reason shown, never a fabricated empty DACL.
        #[cfg(windows)]
        let (acl, acl_read_error) = if single {
            match crabby_core::read_dacl(&path) {
                Ok(dacl) => (Some(dacl), None),
                Err(e) => (None, Some(e.to_string())),
            }
        } else {
            (None, None)
        };
        #[cfg(not(windows))]
        let (acl, acl_read_error): (Option<crabby_core::Dacl>, Option<String>) = (None, None);

        let owner_name = uid.and_then(|u| {
            std::fs::read_to_string("/etc/passwd")
                .map(|t| parse_id_names(&t))
                .unwrap_or_default()
                .get(&u)
                .cloned()
        });
        let group_name = gid.and_then(|g| {
            std::fs::read_to_string("/etc/group")
                .map(|t| parse_id_names(&t))
                .unwrap_or_default()
                .get(&g)
                .cloned()
        });

        let (can_read, can_write, can_execute) = effective_access(&path);
        let details_meta = if single && !is_dir {
            crabby_core::preview::metadata_for(&path)
        } else {
            None
        };

        // Embedded tags for the Metadata tab: single item loads
        // its values; a multi-selection starts blank with nothing
        // marked edited, so untouched fields cannot mass-remove.
        let (tag_format, tag_orig) = if single && !is_dir {
            match crabby_core::read_tags(&path) {
                Ok(tags) => (
                    tags.format.label().to_string(),
                    PROP_TAG_FIELDS
                        .iter()
                        .map(|f| tags.get(*f).unwrap_or_default().to_string())
                        .collect::<Vec<_>>(),
                ),
                Err(_) => (String::new(), vec![String::new(); 8]),
            }
        } else {
            (String::new(), vec![String::new(); 8])
        };
        let mut tag_fields: Vec<TextField> = PROP_TAG_FIELDS
            .iter()
            .enumerate()
            .map(|(i, f)| TextField::new(ui::WidgetId(70 + i as u32), &prop_tag_label(*f)))
            .collect();
        for (field, value) in tag_fields.iter_mut().zip(tag_orig.iter()) {
            field.set_text(value.clone());
        }

        // Folder customization for the Customize tab: single
        // folder only, merged desktop.ini over .directory. A
        // read failure leaves `cust` None (explained disabled
        // tab), never a fabricated empty customization.
        let cust = if single && is_dir {
            crabby_core::folder_custom::read_folder_customization(&path).ok()
        } else {
            None
        };
        let cust_orig = cust
            .as_ref()
            .map(cust_field_texts)
            .unwrap_or_else(|| vec![String::new(); 4]);
        let mut cust_fields: Vec<TextField> = PROP_CUST_FIELDS
            .iter()
            .enumerate()
            .map(|(i, label)| TextField::new(ui::WidgetId(80 + i as u32), &i18n::t(label)))
            .collect();
        for (field, value) in cust_fields.iter_mut().zip(cust_orig.iter()) {
            field.set_text(value.clone());
        }

        let modified = if single {
            meta.as_ref().and_then(|m| time_unix(m.modified()))
        } else {
            // Latest modification across the selection.
            paths
                .iter()
                .filter_map(|p| std::fs::symlink_metadata(p).ok())
                .filter_map(|m| time_unix(m.modified()))
                .max()
        };
        self.properties = Some(PropertiesDlg {
            paths,
            path: path.clone(),
            tab: tab.min(PROP_TABS.len() - 1),
            name_field,
            orig_name,
            is_dir,
            is_symlink,
            link_target: if is_symlink {
                std::fs::read_link(&path).ok()
            } else {
                None
            },
            kind_label,
            extension: entry.map(|e| e.extension).unwrap_or_default(),
            created: if single {
                meta.as_ref().and_then(|m| time_unix(m.created()))
            } else {
                None
            },
            modified,
            accessed: if single {
                meta.as_ref().and_then(|m| time_unix(m.accessed()))
            } else {
                None
            },
            stats,
            stats_rx,
            mode,
            orig_mode: mode,
            multi_orig_modes,
            multi_set_bits: 0,
            multi_clear_bits: 0,
            multi_octal_override: None,
            multi_all_dirs,
            multi_owners_vary,
            multi_groups_vary,
            multi_not_owner,
            mode_field,
            mode_field_focused: false,
            uid,
            gid,
            owner_name,
            group_name,
            can_read,
            can_write,
            can_execute,
            win_attrs,
            orig_win_attrs: win_attrs,
            win_attrs_any,
            orig_acl: acl.clone(),
            acl,
            acl_selected: 0,
            acl_read_error,
            acl_preview: false,
            acl_principal_field: TextField::new(
                ui::WidgetId(43),
                &i18n::t("prop.acl_principal_ph"),
            ),
            acl_principal_focused: false,
            acl_special_open: false,
            acl_special_focus: 0,
            hash_state: HashState::Idle,
            hash_done_bytes: 0,
            sha256: String::new(),
            md5: String::new(),
            hash_error: String::new(),
            hash_rx: None,
            hash_cancel: None,
            verify_field: TextField::new(ui::WidgetId(41), &i18n::t("prop.verify_ph")),
            details_kind: details_meta
                .as_ref()
                .map(|m| m.kind.to_string())
                .unwrap_or_default(),
            details: details_meta.map(|m| m.fields).unwrap_or_default(),
            details_scroll: 0.0,
            status: String::new(),
            tag_fields,
            tag_orig,
            tag_edited: vec![false; 8],
            tag_focus: 0,
            tag_format,
            tag_preserve_modified: false,
            tag_strip_confirm: false,
            cust,
            cust_fields,
            cust_orig,
            cust_edited: vec![false; 4],
            cust_focus: 0,
        });
        self.focus = Focus::None;
    }

    /// Drain background stats/hash messages. Returns true if redraw.
    pub(crate) fn poll_properties(&mut self) -> bool {
        let Some(dlg) = &mut self.properties else {
            return false;
        };
        let mut dirty = false;
        if let Some(rx) = &dlg.stats_rx {
            if let Ok(stats) = rx.try_recv() {
                dlg.stats = Some(stats);
                dlg.stats_rx = None;
                dirty = true;
            }
        }
        if let Some(rx) = &dlg.hash_rx {
            loop {
                match rx.try_recv() {
                    Ok(HashMsg::Progress(n)) => {
                        dlg.hash_done_bytes = n;
                        dirty = true;
                    }
                    Ok(HashMsg::Done { sha256, md5 }) => {
                        dlg.sha256 = sha256;
                        dlg.md5 = md5;
                        dlg.hash_state = HashState::Done;
                        dlg.hash_rx = None;
                        dlg.hash_cancel = None;
                        dirty = true;
                        break;
                    }
                    Ok(HashMsg::Error(e)) => {
                        dlg.hash_error = e;
                        dlg.hash_state = HashState::Failed;
                        dlg.hash_rx = None;
                        dlg.hash_cancel = None;
                        dirty = true;
                        break;
                    }
                    Ok(HashMsg::Cancelled) => {
                        dlg.hash_state = HashState::Idle;
                        dlg.hash_rx = None;
                        dlg.hash_cancel = None;
                        dirty = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        dirty
    }

    fn start_hash(&mut self) {
        let Some(dlg) = &mut self.properties else {
            return;
        };
        if dlg.is_dir || !dlg.single() || dlg.hash_state == HashState::Running {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let path = dlg.path.clone();
        std::thread::spawn(move || match hash_file(&path, &flag, &tx) {
            Ok((sha256, md5)) => {
                let _ = tx.send(HashMsg::Done { sha256, md5 });
            }
            Err(e) if e == "cancelled" => {
                let _ = tx.send(HashMsg::Cancelled);
            }
            Err(e) => {
                let _ = tx.send(HashMsg::Error(e));
            }
        });
        dlg.hash_state = HashState::Running;
        dlg.hash_done_bytes = 0;
        dlg.hash_error.clear();
        dlg.hash_rx = Some(rx);
        dlg.hash_cancel = Some(cancel);
    }

    /// Apply pending name/mode/attribute edits. Keeps the dialog open
    /// with a status line (Explorer-style Apply).
    fn apply_properties(&mut self) {
        let Some(dlg) = &mut self.properties else {
            return;
        };
        if dlg.octal_error() {
            dlg.status = i18n::t("prop.octal_invalid");
            return;
        }
        if let Err(error) = dlg.pending_cust_edit() {
            dlg.status = error;
            return;
        }
        if dlg.acl_dirty() {
            if let Some(error) = dlg.acl_error() {
                dlg.status = i18n::tf("prop.acl_invalid", &[("error", &error)]);
                return;
            }
        }
        if !dlg.dirty() {
            return;
        }
        let mut notes: Vec<String> = Vec::new();
        // Rename first so later steps use the new path.
        if dlg.name_dirty() {
            let new_name = dlg.name_field.text().trim().to_string();
            let old = dlg.path.clone();
            match ops::rename_path(&old, &new_name) {
                Ok(new_path) => {
                    self.library.rename_path(&old, &new_path);
                    self.save_library();
                    self.push_undo(ops::UndoAction::Rename {
                        from: old,
                        to: new_path.clone(),
                    });
                    if let Some(dlg) = &mut self.properties {
                        dlg.paths = vec![new_path.clone()];
                        dlg.path = new_path.clone();
                        dlg.orig_name = new_name;
                    }
                    self.reload();
                    self.tab().selected = HashSet::from([new_path]);
                    notes.push(i18n::t("prop.renamed"));
                }
                Err(e) => {
                    if let Some(dlg) = &mut self.properties {
                        dlg.status =
                            i18n::tf("prop.rename_failed", &[("error", &format!("{e:?}"))]);
                    }
                    return;
                }
            }
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut chmod_undo: Option<ops::UndoAction> = None;
        {
            let Some(dlg) = &mut self.properties else {
                return;
            };
            #[cfg(unix)]
            if !dlg.single() && dlg.mode_dirty() {
                // Batch chmod: readable items only, each to its
                // pending mode. Unreadable items are skipped and
                // counted; per-item read-back decides what the
                // status line may claim.
                let pending = dlg.multi_pending_modes();
                let unreadable = pending.iter().filter(|m| m.is_none()).count();
                let mut requests: Vec<(PathBuf, u32)> = Vec::new();
                let mut request_index: Vec<usize> = Vec::new();
                for (i, (path, mode)) in dlg.paths.iter().zip(pending.iter()).enumerate() {
                    if let Some(mode) = mode {
                        requests.push((path.clone(), *mode));
                        request_index.push(i);
                    }
                }
                match crabby_core::apply_mode_batch(&requests) {
                    Ok(report) => {
                        // Refresh originals from read-back actuals;
                        // failed items keep their prior mode.
                        for (item, &i) in report.items.iter().zip(request_index.iter()) {
                            if let Some(actual) = item.actual {
                                dlg.multi_orig_modes[i] = Some(actual);
                            }
                        }
                        dlg.multi_set_bits = 0;
                        dlg.multi_clear_bits = 0;
                        dlg.multi_octal_override = None;
                        dlg.sync_mode_field();
                        let changes = report.undo_changes();
                        if !changes.is_empty() {
                            chmod_undo = Some(ops::UndoAction::ChmodBatch { changes });
                        }
                        let failed = report.failed() + unreadable;
                        let total = dlg.paths.len();
                        notes.push(if failed == 0 && report.dropped() == 0 {
                            i18n::tf(
                                "prop.permissions_set_multi",
                                &[("count", &i18n::fmt_int(report.succeeded() as i64))],
                            )
                        } else {
                            i18n::tf(
                                "prop.permissions_partial_multi",
                                &[
                                    ("done", &i18n::fmt_int(report.succeeded() as i64)),
                                    ("total", &i18n::fmt_int(total as i64)),
                                    ("failed", &i18n::fmt_int(failed as i64)),
                                    ("dropped", &i18n::fmt_int(report.dropped() as i64)),
                                ],
                            )
                        });
                    }
                    Err(e) => {
                        // Validation failure: nothing was touched.
                        dlg.status = i18n::tf("prop.chmod_failed", &[("error", &e.to_string())]);
                        return;
                    }
                }
            } else if dlg.mode_dirty() {
                if let (Some(requested), Some(previous)) = (dlg.mode, dlg.orig_mode) {
                    match crabby_core::set_unix_mode(&dlg.path, requested) {
                        Ok(actual) => {
                            // The kernel may drop bits it will not
                            // grant (e.g. setgid for a foreign
                            // group). Report the mode that actually
                            // stuck; never claim the requested one.
                            dlg.mode = Some(actual);
                            dlg.orig_mode = Some(actual);
                            dlg.sync_mode_field();
                            let (r, w, x) = effective_access(&dlg.path);
                            dlg.can_read = r;
                            dlg.can_write = w;
                            dlg.can_execute = x;
                            if actual != previous {
                                chmod_undo = Some(ops::UndoAction::Chmod {
                                    path: dlg.path.clone(),
                                    from: previous,
                                    to: actual,
                                });
                            }
                            notes.push(if actual == requested {
                                i18n::tf(
                                    "prop.permissions_set",
                                    &[("mode", &format!("{actual:04o}"))],
                                )
                            } else {
                                i18n::tf(
                                    "prop.permissions_partial",
                                    &[
                                        ("actual", &format!("{actual:04o}")),
                                        ("requested", &format!("{requested:04o}")),
                                    ],
                                )
                            });
                        }
                        Err(e) => {
                            dlg.status =
                                i18n::tf("prop.chmod_failed", &[("error", &e.to_string())]);
                            return;
                        }
                    }
                }
            }
            #[cfg(windows)]
            if dlg.attrs_dirty() {
                match set_windows_attrs(&dlg.path, dlg.win_attrs) {
                    Ok(()) => {
                        dlg.orig_win_attrs = dlg.win_attrs;
                        notes.push(i18n::t("prop.attrs_updated"));
                    }
                    Err(e) => {
                        dlg.status = i18n::tf("prop.attrs_failed", &[("error", &e.to_string())]);
                        return;
                    }
                }
            }
            #[cfg(windows)]
            if dlg.acl_dirty() {
                // Core validates again, writes explicit entries in
                // canonical order, and returns the read-back DACL;
                // that read-back becomes both pending and original,
                // so regenerated inherited entries show as they are.
                let pending = dlg.acl.clone().expect("acl_dirty implies a DACL");
                match crabby_core::apply_dacl(&dlg.path, &pending, dlg.is_dir) {
                    Ok(read_back) => {
                        dlg.acl_selected = dlg
                            .acl_selected
                            .min(read_back.entries.len().saturating_sub(1));
                        dlg.orig_acl = Some(read_back.clone());
                        dlg.acl = Some(read_back);
                        notes.push(i18n::t("prop.acl_updated"));
                    }
                    Err(e) => {
                        dlg.status =
                            i18n::tf("prop.acl_apply_failed", &[("error", &e.to_string())]);
                        return;
                    }
                }
            }
        }
        // Embedded tag edits (Metadata tab): only fields the user
        // edited; batch failures counted, never hidden.
        {
            let Some(dlg) = &mut self.properties else {
                return;
            };
            if dlg.tag_dirty() {
                let edits = dlg.pending_tag_edits();
                let options = crabby_core::TagEditOptions {
                    preserve_modified: dlg.tag_preserve_modified,
                };
                let paths = dlg.paths.clone();
                let report = crabby_core::batch_edit_tags(&paths, &edits, options);
                if report.failed() == 0 {
                    notes.push(i18n::tf(
                        "prop.meta_saved",
                        &[("count", &i18n::fmt_int(report.succeeded() as i64))],
                    ));
                } else {
                    let first_error = report
                        .failures
                        .first()
                        .map(|(_, e)| e.clone())
                        .unwrap_or_default();
                    notes.push(i18n::tf(
                        "prop.meta_partial",
                        &[
                            ("done", &i18n::fmt_int(report.succeeded() as i64)),
                            ("failed", &i18n::fmt_int(report.failed() as i64)),
                            ("error", &first_error),
                        ],
                    ));
                }
                if report.succeeded() > 0 {
                    // Refresh loaded values so the tab shows what
                    // is on disk now and dirty clears honestly.
                    if dlg.single() {
                        if let Ok(tags) = crabby_core::read_tags(&dlg.path) {
                            dlg.tag_format = tags.format.label().to_string();
                            for (i, f) in PROP_TAG_FIELDS.iter().enumerate() {
                                let value = tags.get(*f).unwrap_or_default().to_string();
                                if let Some(tf) = dlg.tag_fields.get_mut(i) {
                                    tf.set_text(value.clone());
                                }
                                if let Some(orig) = dlg.tag_orig.get_mut(i) {
                                    *orig = value;
                                }
                            }
                        }
                    } else {
                        for tf in dlg.tag_fields.iter_mut() {
                            tf.set_text("");
                        }
                    }
                    dlg.tag_edited = vec![false; 8];
                }
            }
        }
        // Folder customization (Customize tab): merge-preserving
        // desktop.ini write through core; the re-read snapshot
        // becomes the new original so dirty clears honestly,
        // and the listing cache follows immediately.
        {
            let Some(dlg) = &mut self.properties else {
                return;
            };
            if dlg.cust_editable() && dlg.cust_dirty() {
                match dlg.pending_cust_edit() {
                    Ok(Some(edit)) => {
                        let dir = dlg.path.clone();
                        match crabby_core::folder_custom::write_desktop_ini(&dir, &edit) {
                            Ok(snapshot) => {
                                let texts = cust_field_texts(&snapshot);
                                for (field, value) in dlg.cust_fields.iter_mut().zip(texts.iter()) {
                                    field.set_text(value.clone());
                                }
                                dlg.cust_orig = texts;
                                dlg.cust_edited = vec![false; 4];
                                if snapshot.is_empty() {
                                    self.folder_custom_cache.remove(&dir);
                                } else {
                                    self.folder_custom_cache.insert(dir, snapshot.clone());
                                }
                                dlg.cust = Some(snapshot);
                                notes.push(i18n::t("prop.cust_saved"));
                            }
                            Err(e) => {
                                dlg.status =
                                    i18n::tf("prop.cust_failed", &[("error", &e.to_string())]);
                                return;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        dlg.status = error;
                        return;
                    }
                }
            }
        }
        if let Some(action) = chmod_undo {
            self.push_undo(action);
        }
        if let Some(dlg) = &mut self.properties {
            dlg.status = if notes.is_empty() {
                i18n::t("prop.no_changes")
            } else {
                notes.join(" \u{00b7} ")
            };
        }
        self.reload();
    }

    /// Copy-properties-as-text (Metadata tab + a11y action).
    pub(crate) fn copy_properties_text(&mut self, window: &mut dyn Window) {
        let Some(dlg) = &self.properties else { return };
        let text = if dlg.single() {
            match crabby_core::properties_for(&dlg.path) {
                Ok(props) => crabby_core::format_properties_text(&props),
                Err(error) => {
                    if let Some(dlg) = &mut self.properties {
                        dlg.status = error.to_string();
                    }
                    return;
                }
            }
        } else {
            let sel = crabby_core::selection_properties(&dlg.paths);
            crabby_core::format_selection_text(&sel)
        };
        window.set_clipboard_text(text);
        if let Some(dlg) = &mut self.properties {
            dlg.status = i18n::t("prop.meta_copied");
        }
    }

    /// Remove-personal-info: first press arms with an explicit
    /// count, second press strips every selected file and
    /// reports exactly what was removed per file aggregate.
    pub(crate) fn strip_properties_metadata(&mut self) {
        let Some(dlg) = &mut self.properties else {
            return;
        };
        if !dlg.tag_strip_confirm {
            dlg.tag_strip_confirm = true;
            dlg.status = i18n::tf(
                "prop.meta_strip_confirm",
                &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
            );
            return;
        }
        dlg.tag_strip_confirm = false;
        let paths = dlg.paths.clone();
        let options = crabby_core::TagEditOptions {
            preserve_modified: dlg.tag_preserve_modified,
        };
        let mut removed: Vec<String> = Vec::new();
        let mut failures = 0usize;
        let mut first_error = String::new();
        for path in &paths {
            match crabby_core::strip_metadata(
                path,
                crabby_core::StripOptions {
                    exif: true,
                    comments: true,
                    all_tags: true,
                },
                options,
            ) {
                Ok(report) => {
                    for item in report.removed {
                        if !removed.contains(&item) {
                            removed.push(item);
                        }
                    }
                }
                Err(error) => {
                    failures += 1;
                    if first_error.is_empty() {
                        first_error = error.to_string();
                    }
                }
            }
        }
        if let Some(dlg) = &mut self.properties {
            dlg.status = if failures > 0 && removed.is_empty() {
                first_error
            } else if failures > 0 {
                format!(
                    "{} ({failures} failed: {first_error})",
                    i18n::tf("prop.meta_stripped", &[("removed", &removed.join(", "))],)
                )
            } else if removed.is_empty() {
                i18n::tf("prop.meta_stripped", &[("removed", "—")])
            } else {
                i18n::tf("prop.meta_stripped", &[("removed", &removed.join(", "))])
            };
            // Tags are gone (or partly): reload single values.
            if dlg.single() {
                match crabby_core::read_tags(&dlg.path) {
                    Ok(tags) => {
                        dlg.tag_format = tags.format.label().to_string();
                        for (i, f) in PROP_TAG_FIELDS.iter().enumerate() {
                            let value = tags.get(*f).unwrap_or_default().to_string();
                            if let Some(tf) = dlg.tag_fields.get_mut(i) {
                                tf.set_text(value.clone());
                            }
                            if let Some(orig) = dlg.tag_orig.get_mut(i) {
                                *orig = value;
                            }
                        }
                    }
                    Err(_) => {
                        for tf in dlg.tag_fields.iter_mut() {
                            tf.set_text("");
                        }
                        dlg.tag_orig = vec![String::new(); 8];
                    }
                }
                dlg.tag_edited = vec![false; 8];
            }
        }
        self.reload();
    }

    fn close_properties(&mut self) {
        if let Some(dlg) = &self.properties {
            if let Some(cancel) = &dlg.hash_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
        }
        self.properties = None;
    }
}

#[cfg(windows)]
fn set_windows_attrs(path: &Path, attrs: u32) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn SetFileAttributesW(name: *const u16, attrs: u32) -> i32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn acl_preset_label(rights: u32) -> String {
    use crabby_core::RightsPreset;
    match RightsPreset::of(rights) {
        RightsPreset::FullControl => i18n::t("prop.acl_preset_full"),
        RightsPreset::Modify => i18n::t("prop.acl_preset_modify"),
        RightsPreset::ReadAndExecute => i18n::t("prop.acl_preset_read_execute"),
        RightsPreset::Read => i18n::t("prop.read"),
        RightsPreset::Write => i18n::t("prop.write"),
        RightsPreset::Custom => format!("{} {rights:#010x}", i18n::t("common.custom")),
    }
}

/// Localized checkbox label for one specific right; file and
/// folder names differ where the right's meaning does.
fn acl_right_label(bit: u32, is_dir: bool) -> String {
    use crabby_core::ntfs_acl::*;
    i18n::t(match (bit, is_dir) {
        (FILE_EXECUTE, true) => "prop.acl_right_traverse_folder",
        (FILE_EXECUTE, false) => "prop.acl_right_execute_file",
        (FILE_READ_DATA, true) => "prop.acl_right_list_folder",
        (FILE_READ_DATA, false) => "prop.acl_right_read_data",
        (FILE_READ_ATTRIBUTES, _) => "prop.acl_right_read_attributes",
        (FILE_READ_EA, _) => "prop.acl_right_read_ea",
        (FILE_WRITE_DATA, true) => "prop.acl_right_create_files",
        (FILE_WRITE_DATA, false) => "prop.acl_right_write_data",
        (FILE_APPEND_DATA, true) => "prop.acl_right_create_folders",
        (FILE_APPEND_DATA, false) => "prop.acl_right_append_data",
        (FILE_WRITE_ATTRIBUTES, _) => "prop.acl_right_write_attributes",
        (FILE_WRITE_EA, _) => "prop.acl_right_write_ea",
        (FILE_DELETE_CHILD, _) => "prop.acl_right_delete_child",
        (DELETE, _) => "prop.acl_right_delete",
        (READ_CONTROL, _) => "prop.acl_right_read_permissions",
        (WRITE_DAC, _) => "prop.acl_right_change_permissions",
        (WRITE_OWNER, _) => "prop.acl_right_take_ownership",
        (SYNCHRONIZE, _) => "prop.acl_right_synchronize",
        _ => "prop.acl_rights",
    })
}

/// SDDL generic codes (`GA GR GW GX`) present in a generic mask,
/// for the mapping line; localized "none" when empty.
fn acl_generic_codes(generic: u32) -> String {
    use crabby_core::ntfs_acl::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE};
    let codes: Vec<&str> = [
        (GENERIC_ALL, "GA"),
        (GENERIC_READ, "GR"),
        (GENERIC_WRITE, "GW"),
        (GENERIC_EXECUTE, "GX"),
    ]
    .iter()
    .filter(|(bit, _)| generic & bit != 0)
    .map(|(_, code)| *code)
    .collect();
    if codes.is_empty() {
        i18n::t("prop.acl_special_none")
    } else {
        codes.join(" ")
    }
}

fn acl_inherits_label(flags: u8) -> String {
    use crabby_core::ntfs_acl::{CONTAINER_INHERIT, INHERIT_ONLY, OBJECT_INHERIT};
    let mut label = match (flags & OBJECT_INHERIT != 0, flags & CONTAINER_INHERIT != 0) {
        (true, true) => "OI+CI".to_string(),
        (false, true) => "CI".to_string(),
        (true, false) => "OI".to_string(),
        (false, false) => "—".to_string(),
    };
    if flags & INHERIT_ONLY != 0 {
        label.push_str("+IO");
    }
    format!("{}: {label}", i18n::t("prop.acl_inherits"))
}

// ---------------------------------------------------------------------------
// Layout (shared by drawing and hit-testing)
// ---------------------------------------------------------------------------

pub(crate) fn prop_rect(w: f32, h: f32) -> Rect {
    let bw = 660.0f32.min(w - 32.0).max(320.0);
    let bh = 584.0f32.min(h - 32.0).max(360.0);
    Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(12.0), bw, bh)
}
pub(crate) fn prop_tab_rect(r: Rect, i: usize) -> Rect {
    let tw = (r.width() - 48.0 - 40.0) / PROP_TABS.len() as f32;
    Rect::new(
        r.left() + 24.0 + i as f32 * (tw + 8.0),
        r.top() + 92.0,
        tw,
        36.0,
    )
}
fn prop_name_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 88.0, r.top() + 24.0, r.width() - 112.0, 36.0)
}
fn prop_content_top(r: Rect) -> f32 {
    r.top() + 144.0
}
pub(crate) fn prop_close_rect(r: Rect) -> Rect {
    Rect::new(r.right() - 24.0 - 110.0, r.bottom() - 60.0, 110.0, 36.0)
}
pub(crate) fn prop_apply_rect(r: Rect) -> Rect {
    Rect::new(r.right() - 24.0 - 228.0, r.bottom() - 60.0, 110.0, 36.0)
}
/// Y of the Attributes checkboxes on the General tab (depends on
/// whether a link-target row is present).
fn prop_attr_y(dlg: &PropertiesDlg, r: Rect) -> f32 {
    let rows = if dlg.link_target.is_some() { 9 } else { 8 };
    prop_content_top(r) + rows as f32 * 30.0 + 26.0
}
fn prop_attr_rect(dlg: &PropertiesDlg, r: Rect, i: usize) -> Rect {
    // 0 = Hidden, 1 = Read-only
    Rect::new(
        r.left() + 24.0 + i as f32 * 170.0,
        prop_attr_y(dlg, r),
        160.0,
        28.0,
    )
}
#[cfg(unix)]
fn prop_perm_rect(r: Rect, row: usize, col: usize) -> Rect {
    // row: 0 owner, 1 group, 2 others; col: 0 read, 1 write, 2 execute
    Rect::new(
        r.left() + 170.0 + col as f32 * 110.0,
        prop_content_top(r) + 108.0 + row as f32 * 40.0,
        34.0,
        34.0,
    )
}
#[cfg(unix)]
fn prop_special_rect(r: Rect, i: usize) -> Rect {
    Rect::new(
        r.left() + 24.0 + i as f32 * 150.0,
        prop_content_top(r) + 252.0,
        140.0,
        28.0,
    )
}
#[cfg(unix)]
fn prop_octal_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 170.0, prop_content_top(r) + 290.0, 110.0, 36.0)
}
#[cfg(windows)]
fn prop_win_attr_rect(r: Rect, i: usize) -> Rect {
    // Compressed rows: the DACL editor lives below the attributes.
    Rect::new(
        r.left() + 24.0 + (i % 2) as f32 * 220.0,
        prop_content_top(r) + 36.0 + (i / 2) as f32 * 36.0,
        200.0,
        32.0,
    )
}

// NTFS ACL section layout, shared by the live Windows editor and
// the disabled non-Windows sample preview. `base` is the heading
// baseline offset from the content top; `rows` entries are visible.
fn prop_acl_list_rect(r: Rect, base: f32, rows: usize) -> Rect {
    Rect::new(
        r.left() + 24.0,
        prop_content_top(r) + base + 22.0,
        r.width() - 48.0,
        rows as f32 * 26.0 + 8.0,
    )
}
fn prop_acl_row_rect(r: Rect, base: f32, row: usize) -> Rect {
    let list = prop_acl_list_rect(r, base, 1);
    Rect::new(
        list.left() + 4.0,
        list.top() + 4.0 + row as f32 * 26.0,
        list.width() - 8.0,
        26.0,
    )
}
/// Visible window start so the selected entry is always shown.
fn prop_acl_window_start(selected: usize, total: usize, rows: usize) -> usize {
    if total <= rows {
        0
    } else {
        selected.saturating_sub(rows - 1).min(total - rows)
    }
}
fn prop_acl_principal_rect(r: Rect, base: f32, rows: usize) -> Rect {
    let list = prop_acl_list_rect(r, base, rows);
    Rect::new(
        list.left(),
        list.bottom() + 8.0,
        r.width() - 48.0 - 92.0,
        32.0,
    )
}
fn prop_acl_add_rect(r: Rect, base: f32, rows: usize) -> Rect {
    let field = prop_acl_principal_rect(r, base, rows);
    Rect::new(field.right() + 8.0, field.top(), 84.0, 32.0)
}
fn prop_acl_action_rect(r: Rect, base: f32, rows: usize, i: usize) -> Rect {
    // 0 = Allow/Deny, 1 = rights preset, 2 = inheritance, 3 = Remove,
    // 4 = Special permissions panel
    let field = prop_acl_principal_rect(r, base, rows);
    let widths = [96.0f32, 140.0, 120.0, 96.0, 128.0];
    let x = r.left() + 24.0 + widths[..i].iter().sum::<f32>() + i as f32 * 8.0;
    Rect::new(x, field.bottom() + 8.0, widths[i], 32.0)
}
fn prop_acl_protected_rect(r: Rect, base: f32, rows: usize) -> Rect {
    let action = prop_acl_action_rect(r, base, rows, 0);
    Rect::new(r.left() + 24.0, action.bottom() + 6.0, 320.0, 26.0)
}
/// Special-permissions panel: overlays the tab content above the
/// Apply/Close row, in both the live editor and the sample preview.
fn prop_acl_special_panel_rect(r: Rect) -> Rect {
    let top = prop_content_top(r) + 4.0;
    Rect::new(
        r.left() + 24.0,
        top,
        r.width() - 48.0,
        r.bottom() - 72.0 - top,
    )
}
fn prop_acl_special_row_h(panel: Rect) -> f32 {
    ((panel.height() - 154.0) / 7.0).clamp(22.0, 30.0)
}
/// Checkbox rect for `SPECIFIC_RIGHTS[index]`: 2 columns x 7 rows,
/// column-major (index 0..7 left, 7..14 right).
fn prop_acl_special_rect(r: Rect, index: usize) -> Rect {
    let panel = prop_acl_special_panel_rect(r);
    let col_w = (panel.width() - 32.0) / 2.0;
    let row_h = prop_acl_special_row_h(panel);
    Rect::new(
        panel.left() + 16.0 + (index / 7) as f32 * col_w,
        panel.top() + 52.0 + (index % 7) as f32 * row_h,
        col_w - 12.0,
        row_h - 2.0,
    )
}
fn prop_acl_special_done_rect(r: Rect) -> Rect {
    let panel = prop_acl_special_panel_rect(r);
    Rect::new(panel.right() - 126.0, panel.bottom() - 44.0, 110.0, 32.0)
}
/// Windows editor geometry (below the attribute checkboxes).
#[cfg_attr(not(windows), allow(dead_code))]
const ACL_WIN_BASE: f32 = 112.0;
#[cfg_attr(not(windows), allow(dead_code))]
const ACL_WIN_ROWS: usize = 3;
/// Disabled sample preview geometry (full tab, non-Windows scene).
const ACL_PREVIEW_BASE: f32 = 40.0;
const ACL_PREVIEW_ROWS: usize = 5;
fn prop_hash_button_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 24.0, prop_content_top(r) + 40.0, 170.0, 36.0)
}
fn prop_copy_rect(r: Rect, which: usize) -> Rect {
    // 0 = SHA-256, 1 = MD5
    Rect::new(
        r.right() - 24.0 - 80.0,
        prop_content_top(r) + 116.0 + which as f32 * 74.0,
        80.0,
        36.0,
    )
}
/// Metadata tab: 8 tag fields in two columns of four.
pub(crate) fn prop_tag_rect(r: Rect, i: usize) -> Rect {
    let (col, row) = (i / 4, i % 4);
    let col_w = (r.width() - 48.0 - 16.0) / 2.0;
    Rect::new(
        r.left() + 24.0 + col as f32 * (col_w + 16.0) + 92.0,
        prop_content_top(r) + 64.0 + row as f32 * 48.0,
        col_w - 92.0,
        36.0,
    )
}
pub(crate) fn prop_tag_label_x(r: Rect, i: usize) -> f32 {
    let col_w = (r.width() - 48.0 - 16.0) / 2.0;
    r.left() + 24.0 + (i / 4) as f32 * (col_w + 16.0)
}
pub(crate) fn prop_meta_preserve_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 24.0, prop_content_top(r) + 264.0, 240.0, 28.0)
}
pub(crate) fn prop_meta_copy_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 24.0, prop_content_top(r) + 304.0, 190.0, 36.0)
}
pub(crate) fn prop_meta_strip_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 226.0, prop_content_top(r) + 304.0, 220.0, 36.0)
}
/// Customize tab: four full-width fields under the intro.
pub(crate) fn prop_cust_rect(r: Rect, i: usize) -> Rect {
    Rect::new(
        r.left() + 170.0,
        prop_content_top(r) + 60.0 + i as f32 * 44.0,
        r.width() - 194.0,
        36.0,
    )
}
pub(crate) fn prop_cust_restore_rect(r: Rect) -> Rect {
    Rect::new(r.left() + 24.0, prop_content_top(r) + 240.0, 190.0, 36.0)
}
fn prop_verify_rect(r: Rect) -> Rect {
    Rect::new(
        r.left() + 24.0,
        prop_content_top(r) + 282.0,
        r.width() - 48.0,
        36.0,
    )
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    extern "C" {
        fn getuid() -> u32;
    }
    Some(unsafe { getuid() })
}

impl App {
    fn prop_button(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        label: &str,
        primary: bool,
        enabled: bool,
    ) {
        let t = &self.theme;
        let bg = if primary && enabled {
            t.accent
        } else if primary {
            t.surface_hover
        } else {
            t.surface
        };
        p.rounded_rect(rect, 8.0, bg);
        if !(primary && enabled) {
            p.border(rect, 8.0, 1.0, t.border);
        }
        let color = if primary && enabled {
            t.accent_text
        } else if enabled {
            t.text
        } else {
            t.text_muted.with_alpha(120)
        };
        let label = text.fit(label, 13.5, rect.width() - 16.0);
        let tw = text.width(&label, 13.5);
        text.draw(
            p,
            &label,
            rect.center().x - tw / 2.0,
            rect.center().y + 5.0,
            13.5,
            color,
        );
    }

    fn prop_checkbox(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        label: &str,
        checked: bool,
        enabled: bool,
    ) {
        self.prop_checkbox_tri(
            p,
            text,
            rect,
            label,
            if checked {
                crabby_core::BitState::All
            } else {
                crabby_core::BitState::None
            },
            enabled,
        );
    }

    /// Tri-state checkbox for multi-selection aggregates: check =
    /// set on all items, dash (indeterminate) = set on some,
    /// empty = set on none.
    fn prop_checkbox_tri(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        label: &str,
        state: crabby_core::BitState,
        enabled: bool,
    ) {
        use crabby_core::BitState;
        let t = &self.theme;
        let box_r = Rect::new(
            rect.left(),
            rect.top() + (rect.height() - 20.0) / 2.0,
            20.0,
            20.0,
        );
        let filled = state != BitState::None && enabled;
        p.rounded_rect(
            box_r,
            5.0,
            match state {
                BitState::All if enabled => t.accent,
                // Indeterminate: softer accent fill so the dash
                // reads as "some", not a full check.
                BitState::Some if enabled => t.accent.with_alpha(165),
                _ => t.control,
            },
        );
        p.border(box_r, 5.0, 1.0, if filled { t.accent } else { t.border });
        let c = box_r.center();
        let ink = if enabled { t.accent_text } else { t.text_muted };
        match state {
            BitState::All => {
                p.line(
                    Point::new(c.x - 5.0, c.y + 0.5),
                    Point::new(c.x - 1.5, c.y + 4.0),
                    2.0,
                    ink,
                );
                p.line(
                    Point::new(c.x - 1.5, c.y + 4.0),
                    Point::new(c.x + 5.5, c.y - 4.5),
                    2.0,
                    ink,
                );
            }
            BitState::Some => {
                p.line(
                    Point::new(c.x - 5.0, c.y),
                    Point::new(c.x + 5.0, c.y),
                    2.5,
                    ink,
                );
            }
            BitState::None => {}
        }
        text.draw(
            p,
            label,
            rect.left() + 28.0,
            rect.center().y + 5.0,
            13.5,
            if enabled { t.text } else { t.text_muted },
        );
    }

    fn prop_kv(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        y: f32,
        label: &str,
        value: &str,
    ) {
        let t = &self.theme;
        text.draw(p, label, r.left() + 24.0, y + 20.0, 13.0, t.text_muted);
        let vx = r.left() + 144.0;
        text.draw(
            p,
            &text.fit(value, 13.5, r.right() - vx - 24.0),
            vx,
            y + 20.0,
            13.5,
            t.text,
        );
    }

    pub(crate) fn draw_properties(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.properties else { return };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = prop_rect(w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);

        // Header: icon + name + subtitle
        let icon_r = Rect::new(r.left() + 24.0, r.top() + 24.0, 48.0, 48.0);
        if dlg.is_dir {
            // Folder drawn from shapes: back panel + tab, front panel.
            let back = Color::rgb(217, 164, 32);
            let front = Color::rgb(245, 197, 66);
            p.rounded_rect(
                Rect::new(icon_r.left() + 2.0, icon_r.top() + 12.0, 20.0, 10.0),
                4.0,
                back,
            );
            p.rounded_rect(
                Rect::new(icon_r.left() + 2.0, icon_r.top() + 16.0, 44.0, 28.0),
                5.0,
                back,
            );
            p.rounded_rect(
                Rect::new(icon_r.left() + 2.0, icon_r.top() + 21.0, 44.0, 23.0),
                5.0,
                front,
            );
            p.line(
                Point::new(icon_r.left() + 6.0, icon_r.top() + 21.5),
                Point::new(icon_r.right() - 6.0, icon_r.top() + 21.5),
                1.0,
                Color::rgb(255, 224, 130),
            );
        } else {
            p.rounded_rect(icon_r, 10.0, t.accent.with_alpha(46));
            // Document sheet with folded corner lines.
            let sheet = Rect::new(icon_r.left() + 14.0, icon_r.top() + 9.0, 20.0, 30.0);
            p.rounded_rect(sheet, 3.0, t.dialog_surface());
            p.border(sheet, 3.0, 1.0, t.accent.with_alpha(150));
            for i in 0..3 {
                let ly = sheet.top() + 10.0 + i as f32 * 6.0;
                p.line(
                    Point::new(sheet.left() + 4.0, ly),
                    Point::new(sheet.right() - 4.0, ly),
                    1.5,
                    t.accent.with_alpha(140),
                );
            }
            if dlg.is_symlink {
                let c = Point::new(icon_r.right() - 11.0, icon_r.bottom() - 11.0);
                p.circle(c, 8.0, t.accent);
                p.line(
                    Point::new(c.x - 3.5, c.y + 3.5),
                    Point::new(c.x + 3.5, c.y - 3.5),
                    2.0,
                    t.accent_text,
                );
                p.line(
                    Point::new(c.x - 0.5, c.y - 3.5),
                    Point::new(c.x + 3.5, c.y - 3.5),
                    2.0,
                    t.accent_text,
                );
                p.line(
                    Point::new(c.x + 3.5, c.y - 3.5),
                    Point::new(c.x + 3.5, c.y + 0.5),
                    2.0,
                    t.accent_text,
                );
            }
        }
        if dlg.single() {
            self.draw_field(p, text, prop_name_rect(r), &dlg.name_field, dlg.tab == 0);
        } else {
            text.draw(
                p,
                &i18n::tf(
                    "common.items",
                    &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
                ),
                r.left() + 88.0,
                r.top() + 50.0,
                20.0,
                t.text,
            );
        }
        let size_label = match &dlg.stats {
            Some(s) => format_size(s.size),
            None => i18n::t("prop.computing_size"),
        };
        let subtitle = format!("{} · {}", dlg.kind_label, size_label);
        text.draw(
            p,
            &text.fit(&subtitle, 13.0, r.width() - 112.0),
            r.left() + 88.0,
            r.top() + 78.0,
            13.0,
            t.text_muted,
        );

        // Tabs: segmented track with a raised selected pill.
        let track = Rect::new(r.left() + 20.0, r.top() + 88.0, r.width() - 40.0, 44.0);
        p.rounded_rect(track, 8.0, t.background);
        p.border(track, 8.0, 1.0, t.border);
        for (i, label) in PROP_TABS.iter().enumerate() {
            let tr = prop_tab_rect(r, i);
            let selected = dlg.tab == i;
            if selected {
                p.shadow(
                    tr,
                    6.0,
                    Point::new(0.0, 1.0),
                    6.0,
                    Color::from_argb_u32(0x2200_0000),
                );
                p.rounded_rect(tr, 6.0, t.content);
                p.border(tr, 6.0, 1.0, t.border);
            }
            let label = i18n::t(label);
            let tw = text.width(&label, 13.5);
            text.draw(
                p,
                &label,
                tr.center().x - tw / 2.0,
                tr.center().y + 5.0,
                13.5,
                if selected { t.text } else { t.text_muted },
            );
        }

        match dlg.tab {
            0 => self.draw_prop_general(p, text, r, dlg),
            1 => self.draw_prop_permissions(p, text, r, dlg),
            2 => self.draw_prop_hashes(p, text, r, dlg),
            3 => self.draw_prop_details(p, text, r, dlg),
            4 => self.draw_prop_metadata(p, text, r, dlg),
            _ => self.draw_prop_customize(p, text, r, dlg),
        }

        // Footer
        p.fill_rect(
            Rect::new(r.left(), r.bottom() - 76.0, r.width(), 1.0),
            t.border,
        );
        let status = if !dlg.status.is_empty() {
            dlg.status.clone()
        } else if dlg.dirty() {
            i18n::t("prop.unsaved")
        } else {
            i18n::t("prop.footer_hint")
        };
        text.draw(
            p,
            &text.fit(&status, 12.0, (r.width() - 288.0).max(40.0)),
            r.left() + 24.0,
            r.bottom() - 37.0,
            12.0,
            t.text_muted,
        );
        self.prop_button(
            p,
            text,
            prop_apply_rect(r),
            &i18n::t("common.apply"),
            false,
            dlg.dirty(),
        );
        self.prop_button(
            p,
            text,
            prop_close_rect(r),
            &i18n::t("common.close"),
            true,
            true,
        );
    }

    fn draw_prop_general(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
    ) {
        let t = &self.theme;
        let top = prop_content_top(r);
        let location = if dlg.single() {
            dlg.path
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/".to_string())
        } else {
            let parent = dlg.paths[0].parent().map(|p| p.to_path_buf());
            if dlg
                .paths
                .iter()
                .all(|p| p.parent().map(|x| x.to_path_buf()) == parent)
            {
                parent
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "/".to_string())
            } else {
                i18n::t("prop.various_locations")
            }
        };
        let (size_v, disk_v, contains_v) = match &dlg.stats {
            Some(s) => (
                i18n::tf(
                    "prop.size_bytes",
                    &[
                        ("size", &i18n::fmt_size(s.size)),
                        ("bytes", &i18n::fmt_int(s.size as i64)),
                    ],
                ),
                i18n::tf(
                    if cfg!(unix) {
                        "prop.size_bytes"
                    } else {
                        "prop.size_bytes_approx"
                    },
                    &[
                        ("size", &i18n::fmt_size(s.on_disk)),
                        ("bytes", &i18n::fmt_int(s.on_disk as i64)),
                    ],
                ),
                i18n::tf(
                    "prop.contains",
                    &[
                        ("files", &i18n::fmt_int(s.files as i64)),
                        (
                            "folders",
                            &i18n::fmt_int(s.folders.saturating_sub(dlg.paths.len() as u64) as i64),
                        ),
                    ],
                ),
            ),
            None => (
                i18n::t("common.computing"),
                i18n::t("common.computing"),
                i18n::t("common.computing"),
            ),
        };
        let mut rows: Vec<(String, String)> = vec![
            (i18n::t("prop.type"), dlg.kind_label.clone()),
            (i18n::t("prop.location"), location),
            (i18n::t("prop.size"), size_v),
            (i18n::t("prop.size_on_disk"), disk_v),
            (i18n::t("prop.contains_label"), contains_v),
            (
                i18n::t("prop.created"),
                dlg.created
                    .map(format_datetime_utc)
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                i18n::t("prop.modified"),
                dlg.modified
                    .map(format_datetime_utc)
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                i18n::t("prop.accessed"),
                dlg.accessed
                    .map(format_datetime_utc)
                    .unwrap_or_else(|| "—".into()),
            ),
        ];
        if let Some(target) = &dlg.link_target {
            rows.push((i18n::t("prop.link_target"), target.display().to_string()));
        }
        for (i, (label, value)) in rows.iter().enumerate() {
            self.prop_kv(p, text, r, top + i as f32 * 30.0, label, value);
            if i + 1 < rows.len() {
                p.fill_rect(
                    Rect::new(
                        r.left() + 24.0,
                        top + i as f32 * 30.0 + 29.0,
                        r.width() - 48.0,
                        1.0,
                    ),
                    t.surface_hover,
                );
            }
        }
        let ay = prop_attr_y(dlg, r);
        text.draw(
            p,
            &i18n::t("prop.attributes"),
            r.left() + 24.0,
            ay - 8.0,
            11.0,
            t.text_muted,
        );
        let enabled = dlg.single();
        self.prop_checkbox(
            p,
            text,
            prop_attr_rect(dlg, r, 0),
            &i18n::t("prop.hidden"),
            dlg.hidden(),
            enabled,
        );
        // Read-only is a mode bit on Unix: with no readable mode
        // there is nothing to toggle, so show it disabled.
        let read_only_enabled = enabled && (cfg!(windows) || dlg.mode.is_some());
        self.prop_checkbox(
            p,
            text,
            prop_attr_rect(dlg, r, 1),
            &i18n::t("prop.read_only"),
            dlg.read_only(),
            read_only_enabled,
        );
        let note = if !dlg.single() {
            i18n::t("prop.attr_note_multi")
        } else if cfg!(unix) && dlg.mode.is_none() {
            i18n::t("prop.mode_unavailable")
        } else if cfg!(windows) {
            i18n::t("prop.attr_note_win")
        } else {
            i18n::t("prop.attr_note_unix")
        };
        text.draw(
            p,
            &text.fit(&note, 12.0, r.width() - 48.0),
            r.left() + 24.0,
            ay + 52.0,
            12.0,
            t.text_muted,
        );
    }

    /// NTFS DACL editor surface. Live on Windows (`enabled` when a
    /// DACL was read for a single item); the non-Windows preview
    /// renders the same surface disabled over sample entries.
    fn draw_prop_acl(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
        base: f32,
        rows: usize,
        enabled: bool,
    ) {
        use crabby_core::ntfs_acl::{
            CONTAINER_INHERIT, INHERITED_ACE, INHERIT_ONLY, NO_PROPAGATE_INHERIT, OBJECT_INHERIT,
        };
        let t = &self.theme;
        let top = prop_content_top(r);
        text.draw(
            p,
            &i18n::t("prop.acl_heading"),
            r.left() + 24.0,
            top + base + 14.0,
            13.5,
            if enabled { t.text } else { t.text_muted },
        );
        let list = prop_acl_list_rect(r, base, rows);
        p.rounded_rect(list, 8.0, t.background);
        p.border(list, 8.0, 1.0, t.border);
        // Column headers inside the list top edge are skipped; the
        // row format is Principal · Allow/Deny · Rights · Inherits.
        let Some(dacl) = &dlg.acl else {
            let message = if !dlg.single() {
                i18n::t("prop.acl_multi")
            } else if let Some(error) = &dlg.acl_read_error {
                i18n::tf("prop.acl_read_failed", &[("error", error)])
            } else {
                i18n::t("prop.acl_windows_only")
            };
            text.draw(
                p,
                &text.fit(&message, 12.5, list.width() - 24.0),
                list.left() + 12.0,
                list.top() + 28.0,
                12.5,
                t.text_muted,
            );
            return;
        };
        if !dacl.present || dacl.entries.is_empty() {
            text.draw(
                p,
                &i18n::t(if dacl.present {
                    "prop.acl_empty"
                } else {
                    "prop.acl_null"
                }),
                list.left() + 12.0,
                list.top() + 28.0,
                12.5,
                t.text_muted,
            );
        }
        let start = prop_acl_window_start(dlg.acl_selected, dacl.entries.len(), rows);
        for (visible, entry) in dacl.entries.iter().skip(start).take(rows).enumerate() {
            let index = start + visible;
            let row = prop_acl_row_rect(r, base, visible);
            if index == dlg.acl_selected {
                p.rounded_rect(
                    row,
                    6.0,
                    if enabled {
                        t.accent.with_alpha(46)
                    } else {
                        t.surface_hover
                    },
                );
            }
            let ink = if enabled && entry.editable() {
                t.text
            } else {
                t.text_muted
            };
            let name = text.fit(entry.display_name(), 13.0, 208.0);
            text.draw(p, &name, row.left() + 8.0, row.center().y + 4.5, 13.0, ink);
            let kind = i18n::t(match entry.kind {
                crabby_core::AceKind::Allow => "prop.acl_allow",
                crabby_core::AceKind::Deny => "prop.acl_deny",
            });
            text.draw(
                p,
                &kind,
                row.left() + 228.0,
                row.center().y + 4.5,
                13.0,
                if entry.kind == crabby_core::AceKind::Deny && enabled {
                    t.danger
                } else {
                    ink
                },
            );
            let preset = acl_preset_label(entry.rights);
            text.draw(
                p,
                &text.fit(&preset, 13.0, 132.0),
                row.left() + 292.0,
                row.center().y + 4.5,
                13.0,
                ink,
            );
            let mut inherits = String::new();
            if entry.flags & OBJECT_INHERIT != 0 {
                inherits.push_str("OI");
            }
            if entry.flags & CONTAINER_INHERIT != 0 {
                if !inherits.is_empty() {
                    inherits.push('+');
                }
                inherits.push_str("CI");
            }
            if entry.flags & NO_PROPAGATE_INHERIT != 0 {
                inherits.push_str("+NP");
            }
            if entry.flags & INHERIT_ONLY != 0 {
                inherits.push_str("+IO");
            }
            if entry.flags & INHERITED_ACE != 0 {
                if !inherits.is_empty() {
                    inherits.push_str(" · ");
                }
                inherits.push_str(&i18n::t("prop.acl_inherited"));
            }
            if inherits.is_empty() {
                inherits.push('—');
            }
            text.draw(
                p,
                &text.fit(&inherits, 12.0, row.width() - 436.0),
                row.left() + 432.0,
                row.center().y + 4.5,
                12.0,
                t.text_muted,
            );
        }
        // Principal field + Add.
        self.draw_field(
            p,
            text,
            prop_acl_principal_rect(r, base, rows),
            &dlg.acl_principal_field,
            enabled && dlg.acl_principal_focused,
        );
        self.prop_button(
            p,
            text,
            prop_acl_add_rect(r, base, rows),
            &i18n::t("prop.acl_add"),
            false,
            enabled,
        );
        // Selected-entry actions; inherited entries are disabled.
        let selected = dlg.acl_selected_entry();
        let entry_enabled = enabled && selected.map(|e| e.editable()).unwrap_or(false);
        let kind_label = match selected.map(|e| e.kind) {
            Some(crabby_core::AceKind::Deny) => i18n::t("prop.acl_deny"),
            _ => i18n::t("prop.acl_allow"),
        };
        let rights_label = selected
            .map(|e| acl_preset_label(e.rights))
            .unwrap_or_else(|| i18n::t("prop.acl_rights"));
        let inherits_label = selected
            .map(|e| acl_inherits_label(e.flags))
            .unwrap_or_else(|| i18n::t("prop.acl_inherits"));
        for (i, label) in [
            kind_label,
            rights_label,
            inherits_label,
            i18n::t("prop.acl_remove"),
            i18n::t("prop.acl_special"),
        ]
        .iter()
        .enumerate()
        {
            // Special opens read-only for inherited entries too;
            // the other actions need an editable entry.
            let button_enabled = if i == 4 {
                enabled && selected.is_some()
            } else {
                entry_enabled && (i != 2 || dlg.is_dir)
            };
            self.prop_button(
                p,
                text,
                prop_acl_action_rect(r, base, rows, i),
                label,
                false,
                button_enabled,
            );
        }
        self.prop_checkbox(
            p,
            text,
            prop_acl_protected_rect(r, base, rows),
            &i18n::t("prop.acl_protected"),
            dacl.protected,
            enabled,
        );
        // Validation: first error in danger ink, else first warning.
        let (message, color) = if let Some(error) = dlg.acl_error() {
            (Some(error), t.danger)
        } else if let Some(warning) = dlg.acl_warning() {
            (Some(warning), t.text_muted)
        } else {
            (None, t.text_muted)
        };
        if let Some(message) = message {
            let protected = prop_acl_protected_rect(r, base, rows);
            text.draw(
                p,
                &text.fit(&message, 12.0, r.width() - 48.0),
                r.left() + 24.0,
                protected.bottom() + 16.0,
                12.0,
                color,
            );
        }
        if dlg.acl_special_open {
            self.draw_prop_acl_special(p, text, r, dlg, enabled);
        }
    }

    /// Special-permissions panel for the selected entry: one
    /// checkbox per specific/standard right (file vs folder
    /// naming), generic-mapping line, mask + preset readout.
    /// Checkbox state is the generic-expanded mask; toggling
    /// materializes generic bits in the pending DACL. Inherited
    /// entries and the sample preview render disabled.
    fn draw_prop_acl_special(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
        enabled: bool,
    ) {
        let t = &self.theme;
        let Some(entry) = dlg.acl_selected_entry() else {
            return;
        };
        let panel = prop_acl_special_panel_rect(r);
        p.shadow(
            panel,
            12.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::from_argb_u32(0x3000_0000),
        );
        p.rounded_rect(panel, 12.0, t.dialog_card());
        p.border(panel, 12.0, 1.0, t.border);
        let entry_enabled = enabled && entry.editable();
        let kind = i18n::t(match entry.kind {
            crabby_core::AceKind::Allow => "prop.acl_allow",
            crabby_core::AceKind::Deny => "prop.acl_deny",
        });
        let title = format!(
            "{} — {} · {}",
            i18n::t("prop.acl_special_title"),
            entry.display_name(),
            kind
        );
        text.draw(
            p,
            &text.fit(&title, 15.0, panel.width() - 32.0),
            panel.left() + 16.0,
            panel.top() + 26.0,
            15.0,
            t.text,
        );
        let mapping = crabby_core::generic_mapping(entry.rights);
        let mask_line = i18n::tf(
            "prop.acl_special_mask",
            &[
                ("mask", &format!("{:#010x}", entry.rights)),
                ("expanded", &format!("{:#010x}", mapping.expanded)),
                ("preset", &acl_preset_label(entry.rights)),
            ],
        );
        text.draw(
            p,
            &text.fit(&mask_line, 12.5, panel.width() - 32.0),
            panel.left() + 16.0,
            panel.top() + 46.0,
            12.5,
            t.text_muted,
        );
        for (index, right) in crabby_core::SPECIFIC_RIGHTS.iter().enumerate() {
            let rect = prop_acl_special_rect(r, index);
            if entry_enabled && index == dlg.acl_special_focus {
                p.rounded_rect(rect, 6.0, t.accent.with_alpha(36));
                p.border(rect, 6.0, 1.0, t.accent);
            }
            let label = acl_right_label(right.bit, dlg.is_dir);
            self.prop_checkbox(
                p,
                text,
                rect,
                &text.fit(&label, 13.5, rect.width() - 36.0),
                mapping.expanded & right.bit != 0,
                entry_enabled,
            );
        }
        let grid_bottom = prop_acl_special_rect(r, 6).bottom();
        let generic_line = i18n::tf(
            "prop.acl_special_generic",
            &[
                ("stored", &acl_generic_codes(mapping.stored_generic)),
                ("covered", &acl_generic_codes(mapping.covered_generic)),
            ],
        );
        text.draw(
            p,
            &text.fit(&generic_line, 12.5, panel.width() - 32.0),
            panel.left() + 16.0,
            grid_bottom + 22.0,
            12.5,
            t.text_muted,
        );
        // One status line, most important first: validation error,
        // inherited read-only, sample banner, warning, else keys.
        let (status, color) = if let Some(error) = dlg.acl_error() {
            (error, t.danger)
        } else if entry.inherited() {
            (i18n::t("prop.acl_special_inherited"), t.text_muted)
        } else if dlg.acl_preview {
            (i18n::t("prop.acl_sample_banner"), t.text_muted)
        } else if let Some(warning) = dlg.acl_warning() {
            (warning, t.text_muted)
        } else {
            (i18n::t("prop.acl_special_hint"), t.text_muted)
        };
        text.draw(
            p,
            &text.fit(&status, 12.0, panel.width() - 158.0),
            panel.left() + 16.0,
            panel.bottom() - 24.0,
            12.0,
            color,
        );
        self.prop_button(
            p,
            text,
            prop_acl_special_done_rect(r),
            &i18n::t("prop.acl_special_done"),
            false,
            true,
        );
    }

    fn draw_prop_permissions(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
    ) {
        let t = &self.theme;
        let top = prop_content_top(r);
        if dlg.acl_preview {
            // Non-Windows sample surface: same editor, disabled,
            // labelled as sample data so it can never be mistaken
            // for this item's real ACL.
            text.draw(
                p,
                &text.fit(&i18n::t("prop.acl_sample_banner"), 13.0, r.width() - 48.0),
                r.left() + 24.0,
                top + 22.0,
                13.0,
                t.text_muted,
            );
            self.draw_prop_acl(p, text, r, dlg, ACL_PREVIEW_BASE, ACL_PREVIEW_ROWS, false);
            return;
        }
        #[cfg(unix)]
        {
            let owner = if dlg.multi_owners_vary {
                i18n::t("prop.perm_various")
            } else {
                match (&dlg.owner_name, dlg.uid) {
                    (Some(name), Some(uid)) => format!("{name} ({uid})"),
                    (None, Some(uid)) => format!("uid {uid}"),
                    _ => "—".to_string(),
                }
            };
            let group = if dlg.multi_groups_vary {
                i18n::t("prop.perm_various")
            } else {
                match (&dlg.group_name, dlg.gid) {
                    (Some(name), Some(gid)) => format!("{name} ({gid})"),
                    (None, Some(gid)) => format!("gid {gid}"),
                    _ => "—".to_string(),
                }
            };
            self.prop_kv(p, text, r, top, &i18n::t("prop.owner"), &owner);
            self.prop_kv(p, text, r, top + 30.0, &i18n::t("prop.group"), &group);
            if dlg.single() {
                let mut access: Vec<String> = Vec::new();
                if dlg.can_read {
                    access.push(i18n::t("prop.access_read"));
                }
                if dlg.can_write {
                    access.push(i18n::t("prop.access_write"));
                }
                if dlg.can_execute {
                    access.push(i18n::t(if dlg.is_dir {
                        "prop.access_search"
                    } else {
                        "prop.access_execute"
                    }));
                }
                let access_v = if access.is_empty() {
                    i18n::t("prop.no_access")
                } else {
                    access.join(", ")
                };
                self.prop_kv(p, text, r, top + 60.0, &i18n::t("prop.you_can"), &access_v);
            } else {
                // Selection summary in place of effective access,
                // which is a per-item fact.
                self.prop_kv(
                    p,
                    text,
                    r,
                    top + 60.0,
                    &i18n::t("prop.selection"),
                    &dlg.kind_label,
                );
            }

            let aggregate = if dlg.single() {
                crabby_core::aggregate_modes(&[dlg.mode])
            } else {
                dlg.multi_pending_aggregate()
            };
            if aggregate.readable == 0 {
                // No readable mode (missing targets, dangling
                // links, denied parents): say so instead of
                // rendering a fake 0000 grid that cannot apply.
                text.draw(
                    p,
                    &text.fit(
                        &i18n::t(if dlg.single() {
                            "prop.mode_unavailable"
                        } else {
                            "prop.mode_unavailable_multi"
                        }),
                        13.5,
                        r.width() - 48.0,
                    ),
                    r.left() + 24.0,
                    top + 124.0,
                    13.5,
                    t.text_muted,
                );
                return;
            }
            let all_dirs = if dlg.single() {
                dlg.is_dir
            } else {
                dlg.multi_all_dirs
            };
            for (col, label) in [
                i18n::t("prop.read"),
                i18n::t("prop.write"),
                i18n::t(if all_dirs {
                    "prop.search_perm"
                } else {
                    "prop.execute"
                }),
            ]
            .iter()
            .enumerate()
            {
                text.draw(
                    p,
                    label,
                    r.left() + 170.0 + col as f32 * 110.0,
                    top + 104.0,
                    12.0,
                    t.text_muted,
                );
            }
            for (row, label) in [
                i18n::t("prop.owner"),
                i18n::t("prop.group"),
                i18n::t("prop.others"),
            ]
            .iter()
            .enumerate()
            {
                text.draw(
                    p,
                    label,
                    r.left() + 24.0,
                    top + 108.0 + row as f32 * 40.0 + 22.0,
                    13.5,
                    t.text,
                );
                for col in 0..3 {
                    let bit = 0o400 >> (row * 3 + col);
                    self.prop_checkbox_tri(
                        p,
                        text,
                        prop_perm_rect(r, row, col),
                        "",
                        aggregate.bit_state(bit),
                        dlg.mode_editable(),
                    );
                }
            }
            for (i, (label, bit)) in [
                (i18n::t("prop.setuid"), 0o4000),
                (i18n::t("prop.setgid"), 0o2000),
                (i18n::t("prop.sticky"), 0o1000),
            ]
            .iter()
            .enumerate()
            {
                self.prop_checkbox_tri(
                    p,
                    text,
                    prop_special_rect(r, i),
                    label,
                    aggregate.bit_state(*bit),
                    dlg.mode_editable(),
                );
            }
            text.draw(
                p,
                &i18n::t(if dlg.single() {
                    "prop.octal_mode"
                } else {
                    "prop.octal_mode_all"
                }),
                r.left() + 24.0,
                top + 313.0,
                13.5,
                t.text,
            );
            self.draw_field(
                p,
                text,
                prop_octal_rect(r),
                &dlg.mode_field,
                dlg.mode_field_focused,
            );
            let mut mode_line = match aggregate.uniform {
                Some(mode) => crabby_core::symbolic_mode(mode, all_dirs),
                None => i18n::t("prop.mode_mixed"),
            };
            if dlg.mode_dirty() {
                mode_line.push_str(&i18n::t("prop.mode_pending"));
            }
            let (mode_line, mode_color) = if dlg.octal_error() {
                (i18n::t("prop.octal_invalid"), t.danger)
            } else {
                (mode_line, t.text)
            };
            text.draw(
                p,
                &text.fit(&mode_line, 13.5, r.right() - (r.left() + 296.0) - 24.0),
                r.left() + 296.0,
                top + 313.0,
                13.5,
                mode_color,
            );
            // Notes, most important first, at most two lines.
            let mut notes: Vec<String> = Vec::new();
            if !dlg.single() && aggregate.is_mixed() {
                notes.push(i18n::t("prop.perm_mixed_note"));
            }
            if aggregate.unreadable > 0 {
                notes.push(i18n::tf(
                    "prop.perm_unreadable_multi",
                    &[("count", &i18n::fmt_int(aggregate.unreadable as i64))],
                ));
            }
            if dlg.is_symlink && dlg.single() {
                notes.push(i18n::t("prop.link_perms_note"));
            }
            if dlg.multi_not_owner
                || (dlg.single()
                    && matches!((dlg.uid, current_uid()), (Some(uid), Some(me)) if uid != me && me != 0))
            {
                notes.push(i18n::t("prop.not_owner_note"));
            }
            // Explained disabled state where it fits: NTFS ACLs
            // are a Windows surface, Unix modes are edited above.
            notes.push(i18n::t("prop.acl_windows_only"));
            for (i, note) in notes.iter().take(2).enumerate() {
                text.draw(
                    p,
                    &text.fit(note, 12.0, r.width() - 48.0),
                    r.left() + 24.0,
                    top + 338.0 + i as f32 * 18.0,
                    12.0,
                    t.text_muted,
                );
            }
        }
        #[cfg(windows)]
        {
            text.draw(
                p,
                &text.fit(&i18n::t("prop.win_attrs_note"), 13.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 22.0,
                13.5,
                t.text_muted,
            );
            for (i, (label, bit)) in [
                (i18n::t("prop.hidden"), 0x2u32),
                (i18n::t("prop.read_only"), 0x1),
                (i18n::t("prop.system_attr"), 0x4),
                (i18n::t("prop.archive_attr"), 0x20),
            ]
            .iter()
            .enumerate()
            {
                // Single items edit attributes; a multi-selection
                // shows the aggregate (all/some/none) disabled
                // rather than pretending one item speaks for all.
                let state = if dlg.win_attrs & bit == *bit {
                    crabby_core::BitState::All
                } else if dlg.win_attrs_any & bit == *bit {
                    crabby_core::BitState::Some
                } else {
                    crabby_core::BitState::None
                };
                self.prop_checkbox_tri(
                    p,
                    text,
                    prop_win_attr_rect(r, i),
                    label,
                    state,
                    dlg.single(),
                );
            }
            self.draw_prop_acl(
                p,
                text,
                r,
                dlg,
                ACL_WIN_BASE,
                ACL_WIN_ROWS,
                dlg.acl_editable(),
            );
        }
        #[cfg(not(any(unix, windows)))]
        {
            text.draw(
                p,
                &text.fit(&i18n::t("prop.perm_unsupported"), 13.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 24.0,
                13.5,
                t.text_muted,
            );
            text.draw(
                p,
                &text.fit(&i18n::t("prop.acl_windows_only"), 13.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 48.0,
                13.5,
                t.text_muted,
            );
        }
    }

    fn draw_prop_hashes(&self, p: &mut Painter, text: &TextRenderer, r: Rect, dlg: &PropertiesDlg) {
        let t = &self.theme;
        let top = prop_content_top(r);
        if !dlg.single() || dlg.is_dir {
            text.draw(
                p,
                &text.fit(&i18n::t("prop.hash_single"), 13.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 24.0,
                13.5,
                t.text_muted,
            );
            return;
        }
        let size = dlg.stats.as_ref().map(|s| s.size).unwrap_or(0);
        text.draw(
            p,
            &text.fit(
                &i18n::tf(
                    "prop.hash_of",
                    &[("name", &dlg.orig_name), ("size", &i18n::fmt_size(size))],
                ),
                13.5,
                r.width() - 48.0,
            ),
            r.left() + 24.0,
            top + 20.0,
            13.5,
            t.text_muted,
        );
        let running = dlg.hash_state == HashState::Running;
        self.prop_button(
            p,
            text,
            prop_hash_button_rect(r),
            &if running {
                i18n::t("common.cancel")
            } else if dlg.hash_state == HashState::Done {
                i18n::t("prop.recompute")
            } else {
                i18n::t("prop.compute_hashes")
            },
            !running,
            true,
        );
        if running {
            let frac = if size > 0 {
                (dlg.hash_done_bytes as f32 / size as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let bar = Rect::new(r.left() + 210.0, top + 46.0, r.width() - 234.0, 8.0);
            p.rounded_rect(bar, 6.0, t.surface_hover);
            p.rounded_rect(
                Rect::new(bar.left(), bar.top(), bar.width() * frac, bar.height()),
                6.0,
                t.accent,
            );
            text.draw(
                p,
                &format!(
                    "{} / {} ({:.0}%)",
                    format_size(dlg.hash_done_bytes),
                    format_size(size),
                    frac * 100.0
                ),
                bar.left(),
                top + 72.0,
                12.0,
                t.text_muted,
            );
        }
        for (which, (label, value)) in [("SHA-256", &dlg.sha256), ("MD5", &dlg.md5)]
            .iter()
            .enumerate()
        {
            let y = top + 118.0 + which as f32 * 74.0;
            text.draw(p, label, r.left() + 24.0, y + 14.0, 12.0, t.text_muted);
            let shown = if value.is_empty() {
                if dlg.hash_state == HashState::Failed {
                    i18n::tf("common.failed", &[("error", &dlg.hash_error)])
                } else {
                    "—".to_string()
                }
            } else {
                (*value).clone()
            };
            text.draw_mono(
                p,
                &text.fit(&shown, 12.5, r.width() - 144.0),
                r.left() + 24.0,
                y + 40.0,
                12.5,
                t.text,
            );
            self.prop_button(
                p,
                text,
                prop_copy_rect(r, which),
                &i18n::t("common.copy"),
                false,
                !value.is_empty(),
            );
        }
        text.draw(
            p,
            &i18n::t("prop.verify_heading"),
            r.left() + 24.0,
            top + 272.0,
            11.0,
            t.text_muted,
        );
        self.draw_field(p, text, prop_verify_rect(r), &dlg.verify_field, true);
        if let Some(matches) = verify_digest(dlg.verify_field.text(), &dlg.sha256, &dlg.md5) {
            text.draw(
                p,
                &if matches {
                    i18n::t("prop.match")
                } else {
                    i18n::t("prop.no_match")
                },
                r.left() + 24.0,
                top + 348.0,
                13.5,
                if matches {
                    Color::rgb(22, 163, 74)
                } else {
                    t.danger
                },
            );
        }
    }

    fn draw_prop_metadata(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
    ) {
        let t = &self.theme;
        let top = prop_content_top(r);
        let intro = if !dlg.single() {
            i18n::tf(
                "prop.meta_multi",
                &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
            )
        } else if dlg.tag_format.is_empty() {
            i18n::t("prop.meta_unsupported")
        } else {
            i18n::tf("prop.meta_format", &[("format", &dlg.tag_format)])
        };
        // Two intro lines max, fitted.
        let mut lines = Vec::new();
        let mut rest = intro.as_str();
        while !rest.is_empty() && lines.len() < 2 {
            let fitted = text.fit(rest, 12.5, r.width() - 48.0);
            if fitted == rest {
                lines.push(fitted);
                break;
            }
            let cut = rest
                .char_indices()
                .take(fitted.chars().count())
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(rest.len());
            let (head, tail) = rest.split_at(cut.min(rest.len()));
            let head = head.trim_end().to_string();
            if head.is_empty() {
                lines.push(fitted);
                break;
            }
            lines.push(head);
            rest = tail.trim_start();
        }
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                r.left() + 24.0,
                top + 20.0 + i as f32 * 18.0,
                12.5,
                t.text_muted,
            );
        }
        for (i, field) in PROP_TAG_FIELDS.iter().enumerate() {
            let rect = prop_tag_rect(r, i);
            text.draw(
                p,
                &text.fit(&prop_tag_label(*field), 12.5, 86.0),
                prop_tag_label_x(r, i),
                rect.center().y + 5.0,
                12.5,
                t.text_muted,
            );
            if let Some(tf) = dlg.tag_fields.get(i) {
                self.draw_field(p, text, rect, tf, dlg.tag_focus == i);
            }
        }
        self.prop_checkbox(
            p,
            text,
            prop_meta_preserve_rect(r),
            &i18n::t("prop.meta_preserve"),
            dlg.tag_preserve_modified,
            true,
        );
        self.prop_button(
            p,
            text,
            prop_meta_copy_rect(r),
            &i18n::t("prop.meta_copy"),
            false,
            true,
        );
        self.prop_button(
            p,
            text,
            prop_meta_strip_rect(r),
            &i18n::t("prop.meta_strip"),
            dlg.tag_strip_confirm,
            true,
        );
        text.draw(
            p,
            &text.fit(&i18n::t("prop.meta_hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            top + 362.0,
            11.5,
            t.text_muted,
        );
    }

    fn draw_prop_customize(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
    ) {
        let t = &self.theme;
        let top = prop_content_top(r);
        if !dlg.cust_editable() {
            let msg = i18n::t("prop.cust_not_folder");
            text.draw(
                p,
                &text.fit(&msg, 12.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 24.0,
                12.5,
                t.text_muted,
            );
            return;
        }
        let custom = dlg.cust.as_ref().expect("cust_editable checked");
        // Intro, wrapped to two fitted lines like Metadata.
        let intro = i18n::t("prop.cust_intro");
        let mut rest = intro.as_str();
        for line in 0..2 {
            if rest.is_empty() {
                break;
            }
            let fitted = text.fit(rest, 12.5, r.width() - 48.0);
            text.draw(
                p,
                &fitted,
                r.left() + 24.0,
                top + 20.0 + line as f32 * 18.0,
                12.5,
                t.text_muted,
            );
            if fitted == rest {
                break;
            }
            let cut = rest
                .char_indices()
                .take(fitted.chars().count())
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(rest.len());
            rest = rest[cut.min(rest.len())..].trim_start();
        }
        for (i, label) in PROP_CUST_FIELDS.iter().enumerate() {
            let rect = prop_cust_rect(r, i);
            text.draw(
                p,
                &text.fit(&i18n::t(label), 12.5, 138.0),
                r.left() + 24.0,
                rect.center().y + 5.0,
                12.5,
                t.text_muted,
            );
            if let Some(field) = dlg.cust_fields.get(i) {
                self.draw_field(p, text, rect, field, dlg.cust_focus == i);
            }
        }
        self.prop_button(
            p,
            text,
            prop_cust_restore_rect(r),
            &i18n::t("prop.cust_restore"),
            false,
            true,
        );
        // Live preview of the current custom icon when it is
        // loadable (relative inside the folder); leaving-folder
        // references keep the note below and no image.
        if let Some(icon) = &custom.icon {
            if let Some(img) = self.folder_icon_image(&dlg.path, icon) {
                let box_rect = Rect::new(r.left() + 230.0, top + 232.0, 52.0, 52.0);
                p.rounded_rect(box_rect, 8.0, t.surface_hover);
                p.border(box_rect, 8.0, 1.0, t.border);
                let scale = (44.0 / img.width as f32).min(44.0 / img.height as f32);
                let dw = img.width as f32 * scale;
                let dh = img.height as f32 * scale;
                Self::blit(
                    p,
                    &img,
                    box_rect.center().x - dw / 2.0,
                    box_rect.center().y - dh / 2.0,
                    dw,
                    dh,
                );
            }
        }
        // Honest-state notes, priority order, four lines max.
        let mut notes: Vec<String> = Vec::new();
        notes.push(i18n::tf("prop.cust_real_name", &[("name", &dlg.orig_name)]));
        if custom.sources.is_empty() {
            notes.push(i18n::t("prop.cust_no_sources"));
        } else {
            let sources = custom
                .sources
                .iter()
                .map(|source| source.label())
                .collect::<Vec<_>>()
                .join(" + ");
            notes.push(i18n::tf("prop.cust_sources", &[("sources", &sources)]));
        }
        for value in [&custom.display_name, &custom.info_tip] {
            if let Some(crabby_core::folder_custom::DisplayText::Resource { module, id }) = value {
                notes.push(i18n::tf(
                    "prop.cust_resource_note",
                    &[("value", &format!("@{module},{id}"))],
                ));
                break;
            }
        }
        if let Some(icon) = &custom.icon {
            notes.push(i18n::tf(
                "prop.cust_icon_kind",
                &[("kind", icon.kind.label())],
            ));
            if icon.kind.leaves_folder() {
                notes.push(i18n::t("prop.cust_icon_leaves"));
            }
        }
        if !custom.localized_names.is_empty() {
            let names = custom
                .localized_names
                .iter()
                .map(|(tag, name)| format!("{tag}: {name}"))
                .collect::<Vec<_>>()
                .join(", ");
            notes.push(i18n::tf("prop.cust_localized", &[("names", &names)]));
        }
        if !custom.diagnostics.is_empty() {
            notes.push(i18n::tf(
                "prop.cust_diagnostics",
                &[
                    ("count", &i18n::fmt_int(custom.diagnostics.len() as i64)),
                    ("first", &custom.diagnostics[0]),
                ],
            ));
        }
        for (i, note) in notes.iter().take(4).enumerate() {
            text.draw(
                p,
                &text.fit(note, 11.5, r.width() - 48.0),
                r.left() + 24.0,
                top + 300.0 + i as f32 * 19.0,
                11.5,
                t.text_muted,
            );
        }
        text.draw(
            p,
            &text.fit(&i18n::t("prop.cust_hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            top + 300.0 + notes.len().min(4) as f32 * 19.0 + 6.0,
            11.5,
            t.text_muted,
        );
    }

    fn draw_prop_details(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: Rect,
        dlg: &PropertiesDlg,
    ) {
        let t = &self.theme;
        let top = prop_content_top(r);
        let mut rows: Vec<(String, String)> = Vec::new();
        if dlg.single() {
            rows.push((
                i18n::t("prop.mime_type"),
                mime_guess(&dlg.extension, dlg.is_dir).to_string(),
            ));
            if !dlg.extension.is_empty() {
                rows.push((i18n::t("prop.extension"), format!(".{}", dlg.extension)));
            }
            if !dlg.details_kind.is_empty() {
                rows.push((i18n::t("prop.metadata"), dlg.details_kind.clone()));
            }
            rows.extend(dlg.details.iter().cloned());
            if dlg.details.is_empty() {
                rows.push((i18n::t("prop.metadata"), i18n::t("prop.metadata_none")));
            }
            if let Some(meta) = self.library.meta(&dlg.path) {
                if !meta.tags.is_empty() {
                    rows.push((i18n::t("prop.tags"), meta.tags.join(", ")));
                }
                if meta.rating > 0 {
                    rows.push((
                        i18n::t("prop.rating"),
                        format!("{} ({}/5)", "★".repeat(meta.rating as usize), meta.rating),
                    ));
                }
                if let Some(color) = &meta.color {
                    rows.push((i18n::t("prop.label"), color.clone()));
                }
                if !meta.comment.is_empty() {
                    rows.push((i18n::t("prop.comment"), meta.comment.clone()));
                }
            }
        } else {
            rows.push((
                i18n::t("prop.selection"),
                i18n::tf(
                    "prop.selection_details",
                    &[("count", &i18n::fmt_int(dlg.paths.len() as i64))],
                ),
            ));
        }
        let clip = Rect::new(r.left(), top, r.width(), r.bottom() - 76.0 - top);
        p.push_clip(clip);
        for (i, (label, value)) in rows.iter().enumerate() {
            let y = top + i as f32 * 30.0 - dlg.details_scroll;
            if y + 30.0 < top || y > clip.bottom() {
                continue;
            }
            self.prop_kv(p, text, r, y, label, value);
        }
        p.pop_clip();
        let total_h = rows.len() as f32 * 30.0;
        if total_h > clip.height() {
            text.draw(
                p,
                &i18n::t("prop.scroll_more"),
                r.right() - 110.0,
                clip.bottom() - 8.0,
                11.0,
                t.text_muted,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

impl App {
    pub(crate) fn properties_click(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        window: &mut dyn Window,
    ) -> bool {
        if self.properties.is_none() {
            return false;
        }
        let r = prop_rect(w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.close_properties();
            return true;
        }
        for i in 0..PROP_TABS.len() {
            if prop_tab_rect(r, i).contains(pt) {
                if let Some(dlg) = &mut self.properties {
                    dlg.tab = i;
                    dlg.mode_field_focused = false;
                }
                return true;
            }
        }
        if prop_close_rect(r).contains(pt) {
            self.close_properties();
            return true;
        }
        if prop_apply_rect(r).contains(pt) {
            self.apply_properties();
            return true;
        }
        let Some(dlg) = &mut self.properties else {
            return true;
        };
        match dlg.tab {
            0 => {
                if dlg.single() && prop_attr_rect(dlg, r, 0).contains(pt) {
                    // Hidden toggle
                    #[cfg(windows)]
                    {
                        dlg.win_attrs ^= 0x2;
                    }
                    #[cfg(not(windows))]
                    {
                        let name = dlg.name_field.text().trim().to_string();
                        let new = if name.starts_with('.') && name.len() > 1 {
                            name[1..].to_string()
                        } else {
                            format!(".{name}")
                        };
                        dlg.name_field.set_text(new);
                    }
                } else if dlg.single() && prop_attr_rect(dlg, r, 1).contains(pt) {
                    // Read-only toggle
                    #[cfg(windows)]
                    {
                        dlg.win_attrs ^= 0x1;
                    }
                    #[cfg(not(windows))]
                    {
                        dlg.toggle_mode_bit(0o200);
                    }
                }
            }
            1 => {
                {
                    #[cfg(unix)]
                    {
                        dlg.mode_field_focused =
                            dlg.mode_editable() && prop_octal_rect(r).contains(pt);
                        if !dlg.mode_field_focused {
                            for row in 0..3 {
                                for col in 0..3 {
                                    if prop_perm_rect(r, row, col).contains(pt) {
                                        dlg.toggle_mode_bit(0o400 >> (row * 3 + col));
                                    }
                                }
                            }
                            for (i, bit) in [0o4000u32, 0o2000, 0o1000].iter().enumerate() {
                                if prop_special_rect(r, i).contains(pt) {
                                    dlg.toggle_mode_bit(*bit);
                                }
                            }
                        }
                    }
                    #[cfg(windows)]
                    {
                        // Multi-selection attributes are aggregate
                        // and disabled; only single items edit.
                        if dlg.single() {
                            for (i, bit) in [0x2u32, 0x1, 0x4, 0x20].iter().enumerate() {
                                if prop_win_attr_rect(r, i).contains(pt) {
                                    dlg.win_attrs ^= bit;
                                    dlg.win_attrs_any = dlg.win_attrs;
                                }
                            }
                        }
                        if dlg.acl_editable() && dlg.acl_special_open {
                            // Panel overlays the editor: Done closes
                            // it, checkboxes toggle pending rights
                            // (inherited entries refuse in the model).
                            if prop_acl_special_done_rect(r).contains(pt) {
                                dlg.acl_close_special();
                            } else {
                                for index in 0..crabby_core::SPECIFIC_RIGHTS.len() {
                                    if prop_acl_special_rect(r, index).contains(pt) {
                                        dlg.acl_toggle_special(index);
                                    }
                                }
                            }
                        } else if dlg.acl_editable() {
                            dlg.acl_principal_focused =
                                prop_acl_principal_rect(r, ACL_WIN_BASE, ACL_WIN_ROWS).contains(pt);
                            if prop_acl_add_rect(r, ACL_WIN_BASE, ACL_WIN_ROWS).contains(pt) {
                                if let Err(error) = dlg.acl_add_principal() {
                                    dlg.status =
                                        i18n::tf("prop.acl_add_failed", &[("error", &error)]);
                                }
                            } else if prop_acl_protected_rect(r, ACL_WIN_BASE, ACL_WIN_ROWS)
                                .contains(pt)
                            {
                                dlg.acl_toggle_protected();
                            } else {
                                for i in 0..5 {
                                    if prop_acl_action_rect(r, ACL_WIN_BASE, ACL_WIN_ROWS, i)
                                        .contains(pt)
                                    {
                                        match i {
                                            0 => dlg.acl_cycle_kind(),
                                            1 => dlg.acl_cycle_rights(),
                                            2 => dlg.acl_cycle_inheritance(),
                                            3 => dlg.acl_remove_selected(),
                                            _ => dlg.acl_open_special(),
                                        }
                                    }
                                }
                                if let Some(dacl) = &dlg.acl {
                                    let start = prop_acl_window_start(
                                        dlg.acl_selected,
                                        dacl.entries.len(),
                                        ACL_WIN_ROWS,
                                    );
                                    for visible in 0..ACL_WIN_ROWS {
                                        if start + visible < dacl.entries.len()
                                            && prop_acl_row_rect(r, ACL_WIN_BASE, visible)
                                                .contains(pt)
                                        {
                                            dlg.acl_selected = start + visible;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            2 => {
                if prop_hash_button_rect(r).contains(pt) {
                    let running = dlg.hash_state == HashState::Running;
                    if running {
                        if let Some(cancel) = &dlg.hash_cancel {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    } else {
                        // start_hash needs &mut self; drop the borrow.
                        let _ = dlg;
                        self.start_hash();
                        return true;
                    }
                } else if prop_copy_rect(r, 0).contains(pt) && !dlg.sha256.is_empty() {
                    window.set_clipboard_text(dlg.sha256.clone());
                    dlg.status = i18n::t("prop.sha_copied");
                } else if prop_copy_rect(r, 1).contains(pt) && !dlg.md5.is_empty() {
                    window.set_clipboard_text(dlg.md5.clone());
                    dlg.status = i18n::t("prop.md5_copied");
                }
            }
            4 => {
                // Copy/strip need &mut self / window: drop borrow.
                let action = if prop_meta_copy_rect(r).contains(pt) {
                    Some("copy")
                } else if prop_meta_strip_rect(r).contains(pt) {
                    Some("strip")
                } else {
                    None
                };
                if let Some(action) = action {
                    let _ = dlg;
                    if action == "copy" {
                        self.copy_properties_text(window);
                    } else {
                        self.strip_properties_metadata();
                    }
                    return true;
                }
                if prop_meta_preserve_rect(r).contains(pt) {
                    dlg.tag_preserve_modified = !dlg.tag_preserve_modified;
                    dlg.tag_strip_confirm = false;
                }
                for i in 0..8 {
                    if prop_tag_rect(r, i).contains(pt) {
                        dlg.tag_focus = i;
                    }
                }
            }
            5 => {
                if prop_cust_restore_rect(r).contains(pt) {
                    dlg.cust_restore_defaults();
                }
                for i in 0..PROP_CUST_FIELDS.len() {
                    if prop_cust_rect(r, i).contains(pt) {
                        dlg.cust_focus = i;
                    }
                }
            }
            _ => {}
        }
        true
    }

    pub(crate) fn properties_key(&mut self, key: Key, mods: Modifiers) -> bool {
        if self.properties.is_none() {
            return false;
        }
        match key {
            // Esc backs out of the special-permissions panel first;
            // a second Esc discards pending edits like everywhere.
            Key::Escape
                if self
                    .properties
                    .as_ref()
                    .map(|d| d.tab == 1 && d.acl_special_open)
                    .unwrap_or(false) =>
            {
                if let Some(dlg) = &mut self.properties {
                    dlg.acl_close_special();
                }
            }
            Key::Escape => self.close_properties(),
            Key::Enter
                if self
                    .properties
                    .as_ref()
                    .map(|d| d.tab == 1 && d.acl_special_open)
                    .unwrap_or(false) =>
            {
                if let Some(dlg) = &mut self.properties {
                    dlg.acl_close_special();
                }
            }
            Key::Enter => {
                if self
                    .properties
                    .as_ref()
                    .map(|d| d.tab == 1 && d.acl_principal_focused && d.acl_editable())
                    .unwrap_or(false)
                {
                    if let Some(dlg) = &mut self.properties {
                        if let Err(error) = dlg.acl_add_principal() {
                            dlg.status = i18n::tf("prop.acl_add_failed", &[("error", &error)]);
                        }
                    }
                } else if self
                    .properties
                    .as_ref()
                    .map(|d| d.octal_error())
                    .unwrap_or(false)
                {
                    if let Some(dlg) = &mut self.properties {
                        dlg.status = i18n::t("prop.octal_invalid");
                    }
                } else if self.properties.as_ref().map(|d| d.dirty()).unwrap_or(false) {
                    self.apply_properties();
                } else {
                    self.close_properties();
                }
            }
            Key::Char(c) if mods.primary() && ('1'..='6').contains(&c) => {
                if let Some(dlg) = &mut self.properties {
                    dlg.tab = (c as u8 - b'1') as usize;
                }
            }
            Key::Tab if mods.primary() => {
                if let Some(dlg) = &mut self.properties {
                    dlg.tab = (dlg.tab + if mods.shift { PROP_TABS.len() - 1 } else { 1 })
                        % PROP_TABS.len();
                }
            }
            Key::F(5) => {
                // Refresh the snapshot, keeping the current tab.
                if let Some(dlg) = &self.properties {
                    let (paths, tab) = (dlg.paths.clone(), dlg.tab);
                    self.open_properties(paths, tab);
                }
            }
            _ => {
                if let Some(dlg) = &mut self.properties {
                    match dlg.tab {
                        0 if dlg.single() => Self::edit_field_key(&mut dlg.name_field, key, mods),
                        1 if dlg.acl_principal_focused && dlg.acl_editable() => {
                            Self::edit_field_key(&mut dlg.acl_principal_field, key, mods);
                        }
                        1 if dlg.mode_field_focused => {
                            Self::edit_field_key(&mut dlg.mode_field, key, mods);
                            dlg.apply_mode_field_text();
                        }
                        1 if dlg.acl_editable() => match key {
                            Key::Down if dlg.acl_special_open => dlg.acl_special_move(0, 1),
                            Key::Up if dlg.acl_special_open => dlg.acl_special_move(0, -1),
                            Key::Right if dlg.acl_special_open => dlg.acl_special_move(1, 0),
                            Key::Left if dlg.acl_special_open => dlg.acl_special_move(-1, 0),
                            Key::Space if dlg.acl_special_open => {
                                let focus = dlg.acl_special_focus;
                                dlg.acl_toggle_special(focus);
                            }
                            Key::Char('s' | 'S') if !dlg.acl_special_open => {
                                dlg.acl_open_special();
                            }
                            Key::Down => {
                                if let Some(dacl) = &dlg.acl {
                                    dlg.acl_selected = (dlg.acl_selected + 1)
                                        .min(dacl.entries.len().saturating_sub(1));
                                }
                            }
                            Key::Up => {
                                dlg.acl_selected = dlg.acl_selected.saturating_sub(1);
                            }
                            _ => {}
                        },
                        2 => Self::edit_field_key(&mut dlg.verify_field, key, mods),
                        3 => match key {
                            Key::Down => dlg.details_scroll += 30.0,
                            Key::Up => dlg.details_scroll = (dlg.details_scroll - 30.0).max(0.0),
                            _ => {}
                        },
                        4 => match key {
                            Key::Tab => {
                                dlg.tag_focus = if mods.shift {
                                    (dlg.tag_focus + 7) % 8
                                } else {
                                    (dlg.tag_focus + 1) % 8
                                };
                            }
                            Key::Down => dlg.tag_focus = (dlg.tag_focus + 1) % 8,
                            Key::Up => dlg.tag_focus = (dlg.tag_focus + 7) % 8,
                            _ => {
                                let focus = dlg.tag_focus.min(7);
                                if let Some(field) = dlg.tag_fields.get_mut(focus) {
                                    let before = field.text().to_string();
                                    Self::edit_field_key(field, key, mods);
                                    if field.text() != before {
                                        if let Some(edited) = dlg.tag_edited.get_mut(focus) {
                                            *edited = true;
                                        }
                                        dlg.tag_strip_confirm = false;
                                    }
                                }
                            }
                        },
                        5 if dlg.cust_editable() => match key {
                            Key::Tab => {
                                dlg.cust_focus = if mods.shift {
                                    (dlg.cust_focus + PROP_CUST_FIELDS.len() - 1)
                                        % PROP_CUST_FIELDS.len()
                                } else {
                                    (dlg.cust_focus + 1) % PROP_CUST_FIELDS.len()
                                };
                            }
                            Key::Down => {
                                dlg.cust_focus = (dlg.cust_focus + 1) % PROP_CUST_FIELDS.len()
                            }
                            Key::Up => {
                                dlg.cust_focus = (dlg.cust_focus + PROP_CUST_FIELDS.len() - 1)
                                    % PROP_CUST_FIELDS.len()
                            }
                            _ => {
                                let focus = dlg.cust_focus.min(PROP_CUST_FIELDS.len() - 1);
                                if let Some(field) = dlg.cust_fields.get_mut(focus) {
                                    let before = field.text().to_string();
                                    Self::edit_field_key(field, key, mods);
                                    if field.text() != before {
                                        if let Some(edited) = dlg.cust_edited.get_mut(focus) {
                                            *edited = true;
                                        }
                                    }
                                }
                            }
                        },
                        _ => {}
                    }
                }
            }
        }
        true
    }

    pub(crate) fn properties_text(&mut self, s: &str) -> bool {
        let Some(dlg) = &mut self.properties else {
            return false;
        };
        match dlg.tab {
            0 if dlg.single() => dlg.name_field.insert(s),
            1 if dlg.acl_principal_focused && dlg.acl_editable() => {
                dlg.acl_principal_field.insert(s);
            }
            1 if dlg.mode_field_focused => {
                dlg.mode_field.insert(s);
                dlg.apply_mode_field_text();
            }
            2 => dlg.verify_field.insert(s),
            4 => {
                let focus = dlg.tag_focus.min(7);
                if let Some(field) = dlg.tag_fields.get_mut(focus) {
                    field.insert(s);
                }
                if let Some(edited) = dlg.tag_edited.get_mut(focus) {
                    *edited = true;
                }
                dlg.tag_strip_confirm = false;
            }
            5 if dlg.cust_editable() => {
                let focus = dlg.cust_focus.min(PROP_CUST_FIELDS.len() - 1);
                if let Some(field) = dlg.cust_fields.get_mut(focus) {
                    field.insert(s);
                }
                if let Some(edited) = dlg.cust_edited.get_mut(focus) {
                    *edited = true;
                }
            }
            _ => {}
        }
        true
    }

    pub(crate) fn properties_wheel(&mut self, delta_y: f32) -> bool {
        let Some(dlg) = &mut self.properties else {
            return false;
        };
        if dlg.tab == 3 {
            dlg.details_scroll = (dlg.details_scroll + delta_y * 3.0).max(0.0);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_hex(data: &[u8]) -> String {
        let mut h = Md5::new();
        h.update(data);
        hex(&h.finalize())
    }

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            md5_hex(&[b'a'; 1_000_000]),
            "7707d6ae4e027c70eea2a935c2296f21"
        );
    }

    #[test]
    fn md5_streaming_matches_one_shot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut h = Md5::new();
        for chunk in data.chunks(777) {
            h.update(chunk);
        }
        assert_eq!(hex(&h.finalize()), md5_hex(&data));
        // Cross-check against core's one-shot MD5 (SMB module).
        assert_eq!(md5_hex(&data), hex(&crabby_core::smb::md5(&data)));
    }

    fn dlg_with_mode(mode: Option<u32>) -> PropertiesDlg {
        let mut mode_field = TextField::new(ui::WidgetId(42), "0755");
        if let Some(m) = mode {
            mode_field.set_text(format!("{m:04o}"));
        }
        PropertiesDlg {
            paths: vec![PathBuf::from("/tmp/item")],
            path: PathBuf::from("/tmp/item"),
            tab: 1,
            name_field: TextField::new(ui::WidgetId(40), "Name"),
            orig_name: "item".into(),
            is_dir: false,
            is_symlink: false,
            link_target: None,
            kind_label: "File".into(),
            extension: String::new(),
            created: None,
            modified: None,
            accessed: None,
            stats: None,
            stats_rx: None,
            mode,
            orig_mode: mode,
            multi_orig_modes: Vec::new(),
            multi_set_bits: 0,
            multi_clear_bits: 0,
            multi_octal_override: None,
            multi_all_dirs: false,
            multi_owners_vary: false,
            multi_groups_vary: false,
            multi_not_owner: false,
            mode_field,
            mode_field_focused: true,
            uid: None,
            gid: None,
            owner_name: None,
            group_name: None,
            can_read: true,
            can_write: true,
            can_execute: false,
            win_attrs: 0,
            orig_win_attrs: 0,
            win_attrs_any: 0,
            acl: None,
            orig_acl: None,
            acl_selected: 0,
            acl_read_error: None,
            acl_preview: false,
            acl_principal_field: TextField::new(ui::WidgetId(43), ""),
            acl_principal_focused: false,
            acl_special_open: false,
            acl_special_focus: 0,
            hash_state: HashState::Idle,
            hash_done_bytes: 0,
            sha256: String::new(),
            md5: String::new(),
            hash_error: String::new(),
            hash_rx: None,
            hash_cancel: None,
            verify_field: TextField::new(ui::WidgetId(41), ""),
            details_kind: String::new(),
            details: Vec::new(),
            details_scroll: 0.0,
            status: String::new(),
            tag_fields: (0..8)
                .map(|i| TextField::new(ui::WidgetId(70 + i as u32), ""))
                .collect(),
            tag_orig: vec![String::new(); 8],
            tag_edited: vec![false; 8],
            tag_focus: 0,
            tag_format: String::new(),
            tag_preserve_modified: false,
            tag_strip_confirm: false,
            cust: None,
            cust_fields: (0..4)
                .map(|i| TextField::new(ui::WidgetId(80 + i as u32), ""))
                .collect(),
            cust_orig: vec![String::new(); 4],
            cust_edited: vec![false; 4],
            cust_focus: 0,
        }
    }

    #[test]
    fn mode_checkboxes_and_octal_field_stay_in_sync() {
        let mut dlg = dlg_with_mode(Some(0o644));
        assert!(!dlg.mode_dirty());
        assert!(!dlg.octal_error());
        dlg.toggle_mode_bit(0o100); // owner execute
        assert_eq!(dlg.mode, Some(0o744));
        assert_eq!(dlg.mode_field.text(), "0744");
        assert!(dlg.mode_dirty());
        dlg.toggle_mode_bit(0o4000); // setuid
        assert_eq!(dlg.mode_field.text(), "4744");
        // Typing a valid octal mode moves the checkboxes' state.
        dlg.mode_field.set_text("640");
        dlg.apply_mode_field_text();
        assert_eq!(dlg.mode, Some(0o640));
        assert!(!dlg.octal_error());
        // read_only() reads the Windows attribute bit on Windows and
        // the owner-write mode bit elsewhere.
        #[cfg(not(windows))]
        assert!(!dlg.read_only());
        dlg.mode_field.set_text("0444");
        dlg.apply_mode_field_text();
        assert_eq!(dlg.mode, Some(0o444));
        #[cfg(not(windows))]
        assert!(dlg.read_only());
    }

    #[test]
    fn invalid_octal_text_blocks_without_changing_mode() {
        let mut dlg = dlg_with_mode(Some(0o644));
        for bad in ["", "7", "888", "0o755", "12345"] {
            dlg.mode_field.set_text(bad);
            dlg.apply_mode_field_text();
            assert_eq!(dlg.mode, Some(0o644), "{bad:?} must not move the mode");
            assert!(dlg.octal_error(), "{bad:?} must flag an error");
        }
        // Fixing the field clears the error and applies the value.
        dlg.mode_field.set_text("600");
        dlg.apply_mode_field_text();
        assert!(!dlg.octal_error());
        assert_eq!(dlg.mode, Some(0o600));
    }

    #[test]
    fn unreadable_mode_is_not_editable() {
        let mut dlg = dlg_with_mode(None);
        assert!(!dlg.mode_editable());
        dlg.toggle_mode_bit(0o200);
        assert_eq!(dlg.mode, None);
        assert!(!dlg.mode_dirty());
        assert!(!dlg.octal_error());
        assert!(!dlg.read_only());
    }

    fn dlg_with_multi_modes(modes: Vec<Option<u32>>) -> PropertiesDlg {
        let mut dlg = dlg_with_mode(None);
        dlg.paths = (0..modes.len())
            .map(|i| PathBuf::from(format!("/tmp/item{i}")))
            .collect();
        dlg.path = dlg.paths[0].clone();
        dlg.multi_orig_modes = modes;
        dlg.mode_field = TextField::new(ui::WidgetId(42), "mixed");
        dlg.sync_mode_field();
        dlg
    }

    #[cfg(unix)]
    #[test]
    fn multi_aggregate_and_toggle_cycle() {
        use crabby_core::BitState;
        // Owner read on all, owner execute on some, group write
        // on none, sticky on some.
        let mut dlg = dlg_with_multi_modes(vec![Some(0o644), Some(0o755), Some(0o1755)]);
        let agg = dlg.multi_pending_aggregate();
        assert_eq!(agg.bit_state(0o400), BitState::All);
        assert_eq!(agg.bit_state(0o100), BitState::Some);
        assert_eq!(agg.bit_state(0o020), BitState::None);
        assert_eq!(agg.bit_state(0o1000), BitState::Some);
        assert!(!dlg.mode_dirty());
        assert_eq!(dlg.mode_field.text(), "", "mixed has no octal mode");
        assert!(!dlg.octal_error(), "empty mixed field is not an error");

        // Mixed -> set for all (untouched bits keep per-item values).
        dlg.toggle_mode_bit(0o100);
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o744), Some(0o755), Some(0o1755)]
        );
        assert!(dlg.mode_dirty());
        // -> clear for all.
        dlg.toggle_mode_bit(0o100);
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o644), Some(0o655), Some(0o1655)]
        );
        // -> restore the original mix, no longer dirty.
        dlg.toggle_mode_bit(0o100);
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o644), Some(0o755), Some(0o1755)]
        );
        assert!(!dlg.mode_dirty());

        // Uniform bit flips for all and back.
        dlg.toggle_mode_bit(0o400);
        assert_eq!(
            dlg.multi_pending_aggregate().bit_state(0o400),
            BitState::None
        );
        dlg.toggle_mode_bit(0o400);
        assert!(!dlg.mode_dirty());
        // Uniform-off bit sets for all and back.
        dlg.toggle_mode_bit(0o020);
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o664), Some(0o775), Some(0o1775)]
        );
        dlg.toggle_mode_bit(0o020);
        assert!(!dlg.mode_dirty());
    }

    #[cfg(unix)]
    #[test]
    fn multi_octal_override_applies_to_all() {
        let mut dlg = dlg_with_multi_modes(vec![Some(0o644), Some(0o600), None]);
        assert!(dlg.mode_editable() == cfg!(unix));
        // Invalid text blocks without touching pending modes.
        dlg.mode_field.set_text("888");
        dlg.apply_mode_field_text();
        assert!(dlg.octal_error());
        assert!(!dlg.mode_dirty());
        // Valid octal applies to all readable items; the
        // unreadable one stays skipped.
        dlg.mode_field.set_text("640");
        dlg.apply_mode_field_text();
        assert!(!dlg.octal_error());
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o640), Some(0o640), None]
        );
        assert!(dlg.mode_dirty());
        // Toggling a checkbox flips inside the uniform override.
        dlg.toggle_mode_bit(0o100);
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o740), Some(0o740), None]
        );
        assert_eq!(dlg.mode_field.text(), "0740");
        // Clearing the field drops the override.
        dlg.mode_field.set_text("");
        dlg.apply_mode_field_text();
        assert_eq!(
            dlg.multi_pending_modes(),
            vec![Some(0o644), Some(0o600), None]
        );
        assert!(!dlg.mode_dirty());
        assert!(!dlg.octal_error());
    }

    #[cfg(unix)]
    #[test]
    fn multi_uniform_and_unreadable_states() {
        // Uniform selection shows its octal mode and is not dirty.
        let mut dlg = dlg_with_multi_modes(vec![Some(0o640), Some(0o640)]);
        assert_eq!(dlg.mode_field.text(), "0640");
        assert!(!dlg.mode_dirty());
        dlg.toggle_mode_bit(0o004);
        assert_eq!(dlg.mode_field.text(), "0644");
        assert!(dlg.mode_dirty());

        // Nothing readable: not editable, toggles are no-ops, no
        // fake uniform mode.
        let mut dlg = dlg_with_multi_modes(vec![None, None]);
        assert!(!dlg.mode_editable());
        dlg.toggle_mode_bit(0o400);
        assert_eq!(dlg.multi_pending_modes(), vec![None, None]);
        assert!(!dlg.mode_dirty());
        assert_eq!(dlg.mode_field.text(), "");
        assert!(!dlg.octal_error());
        dlg.mode_field.set_text("644");
        dlg.apply_mode_field_text();
        assert_eq!(dlg.multi_octal_override, None);
    }

    fn dlg_with_acl() -> PropertiesDlg {
        let mut dlg = dlg_with_mode(None);
        dlg.is_dir = true;
        let dacl =
            crabby_core::Dacl::from_sddl("D:(A;OICI;FA;;;BA)(A;OICIID;0x001200a9;;;BU)").unwrap();
        dlg.orig_acl = Some(dacl.clone());
        dlg.acl = Some(dacl);
        dlg
    }

    #[test]
    fn acl_editing_cycles_and_dirty() {
        use crabby_core::{AceKind, RightsPreset};
        let mut dlg = dlg_with_acl();
        assert!(dlg.acl_editable());
        assert!(!dlg.acl_dirty());
        assert!(dlg.acl_error().is_none());
        // Rights preset cycle: Full -> Modify.
        dlg.acl_cycle_rights();
        assert_eq!(
            dlg.acl.as_ref().unwrap().entries[0].rights,
            RightsPreset::Modify.mask()
        );
        assert!(dlg.acl_dirty());
        // Kind flip re-canonicalizes (deny first) and stays selected.
        dlg.acl_cycle_kind();
        assert_eq!(dlg.acl_selected, 0);
        assert_eq!(dlg.acl.as_ref().unwrap().entries[0].kind, AceKind::Deny);
        // Inheritance cycle OI+CI -> CI -> OI -> OI+CI+IO -> none.
        for expected in [0x02u8, 0x01, 0x0b, 0x00, 0x03] {
            dlg.acl_cycle_inheritance();
            assert_eq!(dlg.acl.as_ref().unwrap().entries[0].flags, expected);
        }
        // Protected toggle.
        dlg.acl_toggle_protected();
        assert!(dlg.acl.as_ref().unwrap().protected);
        // Inherited entry (index 1) refuses every edit.
        dlg.acl_selected = 1;
        let before = dlg.acl.clone();
        dlg.acl_cycle_kind();
        dlg.acl_cycle_rights();
        dlg.acl_cycle_inheritance();
        dlg.acl_remove_selected();
        assert_eq!(dlg.acl, before, "inherited entry is display-only");
        // Removing the explicit entry leaves only the inherited one.
        dlg.acl_selected = 0;
        dlg.acl_remove_selected();
        assert_eq!(dlg.acl.as_ref().unwrap().entries.len(), 1);
        assert!(dlg.acl.as_ref().unwrap().entries[0].inherited());
    }

    #[test]
    fn acl_special_panel_toggles_custom_mask() {
        use crabby_core::ntfs_acl::{DELETE, FILE_READ_DATA, WRITE_DAC};
        let mut dlg = dlg_with_acl();
        // Open on Administrators (Full control): unchecking Change
        // permissions yields a custom mask, pending until Apply.
        dlg.acl_open_special();
        assert!(dlg.acl_special_open);
        let index = crabby_core::SPECIFIC_RIGHTS
            .iter()
            .position(|r| r.bit == WRITE_DAC)
            .unwrap();
        dlg.acl_toggle_special(index);
        let entry = &dlg.acl.as_ref().unwrap().entries[dlg.acl_selected];
        assert_eq!(
            entry.rights,
            crabby_core::ntfs_acl::FILE_ALL_ACCESS & !WRITE_DAC
        );
        assert_eq!(
            crabby_core::RightsPreset::of(entry.rights),
            crabby_core::RightsPreset::Custom
        );
        assert!(dlg.acl_dirty());
        assert!(dlg.acl_error().is_none());
        // Custom mask round-trips through SDDL unchanged.
        let dacl = dlg.acl.as_ref().unwrap();
        assert_eq!(
            &crabby_core::Dacl::from_sddl(&dacl.to_sddl()).unwrap(),
            dacl
        );
        // Keyboard focus moves in the 2x7 grid and clamps.
        dlg.acl_special_focus = 0;
        dlg.acl_special_move(0, 1);
        assert_eq!(dlg.acl_special_focus, 1);
        dlg.acl_special_move(1, 0);
        assert_eq!(dlg.acl_special_focus, 8);
        dlg.acl_special_move(1, 99);
        assert_eq!(dlg.acl_special_focus, 13);
        dlg.acl_special_move(-9, -99);
        assert_eq!(dlg.acl_special_focus, 0);
        // Generic stored mask materializes on first toggle.
        dlg.acl = crabby_core::Dacl::from_sddl("D:(A;OICI;GR;;;BU)").ok();
        dlg.acl_selected = 0;
        let read = crabby_core::SPECIFIC_RIGHTS
            .iter()
            .position(|r| r.bit == FILE_READ_DATA)
            .unwrap();
        dlg.acl_toggle_special(read);
        assert_eq!(
            dlg.acl.as_ref().unwrap().entries[0].rights,
            crabby_core::ntfs_acl::FILE_GENERIC_READ & !FILE_READ_DATA
        );
        // Inherited entry: panel opens but toggles are inert.
        let mut dlg = dlg_with_acl();
        dlg.acl_selected = 1;
        dlg.acl_open_special();
        assert!(dlg.acl_special_open);
        let before = dlg.acl.clone();
        dlg.acl_toggle_special(0);
        assert_eq!(dlg.acl, before);
        // Preview: never opens interactively, toggles inert.
        dlg.acl_close_special();
        dlg.acl_preview = true;
        dlg.acl_selected = 0;
        dlg.acl_open_special();
        assert!(!dlg.acl_special_open);
        dlg.acl_toggle_special(0);
        assert_eq!(dlg.acl, before);
        // Unchecking the last right is a validation error (Apply
        // blocked), matching the existing zero-rights rule.
        let mut dlg = dlg_with_acl();
        dlg.acl = crabby_core::Dacl::from_sddl("D:(A;;0x00010000;;;BU)").ok();
        dlg.acl_selected = 0;
        let delete = crabby_core::SPECIFIC_RIGHTS
            .iter()
            .position(|r| r.bit == DELETE)
            .unwrap();
        dlg.acl_toggle_special(delete);
        assert!(dlg.acl_error().is_some());
    }

    #[test]
    fn acl_right_labels_file_vs_folder() {
        use crabby_core::ntfs_acl::{FILE_EXECUTE, FILE_READ_DATA, WRITE_DAC};
        assert_ne!(
            acl_right_label(FILE_READ_DATA, true),
            acl_right_label(FILE_READ_DATA, false)
        );
        assert_ne!(
            acl_right_label(FILE_EXECUTE, true),
            acl_right_label(FILE_EXECUTE, false)
        );
        assert_eq!(
            acl_right_label(WRITE_DAC, true),
            acl_right_label(WRITE_DAC, false)
        );
        for right in crabby_core::SPECIFIC_RIGHTS {
            assert!(!acl_right_label(right.bit, true).is_empty());
            assert!(!acl_right_label(right.bit, false).is_empty());
        }
    }

    #[test]
    fn acl_add_principal_by_sid_and_preview_disabled() {
        let mut dlg = dlg_with_acl();
        dlg.acl_principal_field.set_text("S-1-5-11");
        dlg.acl_add_principal().unwrap();
        let dacl = dlg.acl.as_ref().unwrap();
        assert_eq!(dacl.entries.len(), 3);
        let added = &dacl.entries[dlg.acl_selected];
        assert_eq!(added.sid, crabby_core::Sid::authenticated_users());
        assert_eq!(
            crabby_core::RightsPreset::of(added.rights),
            crabby_core::RightsPreset::ReadAndExecute
        );
        assert_eq!(added.flags, 0x03, "folder entry inherits OI+CI");
        assert_eq!(dlg.acl_principal_field.text(), "", "field cleared");
        // Adding again merges instead of duplicating.
        dlg.acl_principal_field.set_text("S-1-5-11");
        dlg.acl_add_principal().unwrap();
        assert_eq!(dlg.acl.as_ref().unwrap().entries.len(), 3);
        // Empty principal is an error, not a silent no-op.
        assert!(dlg.acl_add_principal().is_err());
        // Preview surface: never editable, never dirty, edits inert.
        dlg.acl_preview = true;
        dlg.orig_acl = None;
        assert!(!dlg.acl_editable());
        assert!(!dlg.acl_dirty());
        let before = dlg.acl.clone();
        dlg.acl_cycle_kind();
        dlg.acl_remove_selected();
        dlg.acl_toggle_protected();
        assert_eq!(dlg.acl, before);
        dlg.acl_principal_field.set_text("S-1-5-18");
        assert!(dlg.acl_add_principal().is_err());
    }

    #[test]
    fn acl_validation_error_blocks_and_warns() {
        let mut dlg = dlg_with_acl();
        dlg.is_dir = false;
        // Inheritance flags on a file are an Apply-blocking error.
        assert!(dlg.acl_error().is_some());
        dlg.is_dir = true;
        assert!(dlg.acl_error().is_none());
        // Deny Everyone full control warns but does not error.
        dlg.acl = crabby_core::Dacl::from_sddl("D:(D;;FA;;;WD)").ok();
        assert!(dlg.acl_error().is_none());
        assert!(dlg.acl_warning().is_some());
    }

    #[test]
    fn passwd_group_parsing() {
        let text = "root:x:0:0:root:/root:/bin/bash\n\
                    daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                    broken line\n\
                    roshan:x:1000:1000:Roshan:/home/roshan:/bin/bash\n\
                    dup:x:1000:1000::/:/bin/false\n";
        let map = parse_id_names(text);
        assert_eq!(map.get(&0).map(|s| s.as_str()), Some("root"));
        assert_eq!(map.get(&1000).map(|s| s.as_str()), Some("roshan"));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn datetime_and_mime() {
        assert_eq!(format_datetime_utc(0), "—");
        assert_eq!(format_datetime_utc(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(mime_guess("png", false), "image/png");
        assert_eq!(mime_guess("", true), "inode/directory");
        assert_eq!(mime_guess("unknownext", false), "application/octet-stream");
    }

    #[test]
    fn verify_digest_matching() {
        let sha = "a".repeat(64);
        let md5 = "b".repeat(32);
        assert_eq!(verify_digest("", &sha, &md5), None);
        assert_eq!(verify_digest(&sha, "", ""), None);
        assert_eq!(verify_digest(&sha.to_uppercase(), &sha, &md5), Some(true));
        assert_eq!(verify_digest(&md5, &sha, &md5), Some(true));
        assert_eq!(verify_digest("deadbeef", &sha, &md5), Some(false));
        // Whitespace inside a pasted digest is tolerated.
        let spaced = format!("{} {}", &sha[..32], &sha[32..]);
        assert_eq!(verify_digest(&spaced, &sha, &md5), Some(true));
    }

    #[test]
    fn stats_and_hash_on_real_files() {
        let dir = std::env::temp_dir().join(format!("crabby-props-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"hello").unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"world!").unwrap();
        let stats = compute_stats(&dir);
        assert_eq!(stats.size, 11);
        assert_eq!(stats.files, 2);
        assert_eq!(stats.folders, 2); // root + sub
        assert!(stats.on_disk >= stats.size);

        let (tx, _rx) = std::sync::mpsc::channel();
        let cancel = AtomicBool::new(false);
        let (sha, md5) = hash_file(&dir.join("a.txt"), &cancel, &tx).unwrap();
        assert_eq!(
            sha,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(md5, "5d41402abc4b2a76b9719d911017c592");

        let cancel = AtomicBool::new(true);
        assert!(hash_file(&dir.join("a.txt"), &cancel, &tx).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_tab_only_edited_fields_apply() {
        // Untouched blank fields never become removals (the
        // multi-selection mass-remove trap); edited-empty does.
        let mut dlg = dlg_with_mode(None);
        dlg.tab = 4;
        assert!(!dlg.tag_dirty());
        assert!(dlg.pending_tag_edits().is_empty());
        dlg.tag_fields[0].set_text("Harbour");
        dlg.tag_edited[0] = true;
        dlg.tag_fields[7].set_text("");
        dlg.tag_edited[7] = true;
        let edits = dlg.pending_tag_edits();
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].value.as_deref(), Some("Harbour"));
        assert_eq!(edits[1].value, None);
        assert!(dlg.dirty());
    }

    #[test]
    fn metadata_png_edit_and_strip_round_trip() {
        fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut crc_data = kind.to_vec();
            crc_data.extend_from_slice(data);
            out.extend_from_slice(&crabby_core::crc32(&crc_data).to_be_bytes());
            out
        }
        let dir = std::env::temp_dir().join(format!("crabby-meta-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend(chunk(b"tEXt", b"Title\0Old"));
        png.extend(chunk(b"IEND", &[]));
        let photo = dir.join("a.png");
        std::fs::write(&photo, &png).unwrap();
        let mut app = App::new();
        app.open_properties(vec![photo.clone()], 4);
        {
            let dlg = app.properties.as_ref().unwrap();
            assert_eq!(dlg.tab, 4);
            assert_eq!(dlg.tag_fields[0].text(), "Old");
            assert!(!dlg.tag_format.is_empty());
        }
        app.properties_text("New title");
        // properties_text edits focused field 0 by appending;
        // set exact value for the assertion below.
        if let Some(dlg) = &mut app.properties {
            dlg.tag_fields[0].set_text("New title");
            dlg.tag_edited[0] = true;
        }
        app.apply_properties();
        let tags = crabby_core::read_tags(&photo).unwrap();
        assert_eq!(tags.get(crabby_core::TagField::Title), Some("New title"));
        assert!(!app.properties.as_ref().unwrap().tag_dirty());
        // Strip needs the confirming second press.
        app.strip_properties_metadata();
        assert!(crabby_core::read_tags(&photo)
            .unwrap()
            .get(crabby_core::TagField::Title)
            .is_some());
        app.strip_properties_metadata();
        assert!(crabby_core::read_tags(&photo)
            .map(|t| t.get(crabby_core::TagField::Title).is_none())
            .unwrap_or(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief2311_jpeg_exif_title_edit_round_trip() {
        // Explorer Details tab over JPEG EXIF: seed a title via
        // core (creates the EXIF segment), see it in the dialog,
        // edit it there, and read it back from disk.
        let dir = std::env::temp_dir().join(format!("crabby-exif-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let photo = dir.join("a.jpg");
        let mut jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x42,
        ];
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        std::fs::write(&photo, &jpeg).unwrap();
        crabby_core::edit_tags(
            &photo,
            &[crabby_core::TagEdit::set(
                crabby_core::TagField::Title,
                "Harbour",
            )],
            crabby_core::TagEditOptions::default(),
        )
        .unwrap();
        let mut app = App::new();
        app.open_properties(vec![photo.clone()], 4);
        {
            let dlg = app.properties.as_ref().unwrap();
            assert_eq!(dlg.tab, 4);
            assert_eq!(dlg.tag_fields[0].text(), "Harbour");
            assert!(!dlg.tag_format.is_empty());
        }
        if let Some(dlg) = &mut app.properties {
            dlg.tag_fields[0].set_text("Harbour at dusk");
            dlg.tag_edited[0] = true;
        }
        app.apply_properties();
        let tags = crabby_core::read_tags(&photo).unwrap();
        assert_eq!(
            tags.get(crabby_core::TagField::Title),
            Some("Harbour at dusk")
        );
        assert!(!app.properties.as_ref().unwrap().tag_dirty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1241_customize_only_edited_fields_apply() {
        let mut dlg = dlg_with_mode(None);
        dlg.is_dir = true;
        dlg.cust = Some(crabby_core::folder_custom::FolderCustomization::default());
        dlg.tab = 5;
        assert!(dlg.cust_editable());
        assert!(!dlg.cust_dirty());
        assert_eq!(dlg.pending_cust_edit().unwrap(), None);
        // Edited display name + edited-empty icon; untouched
        // info tip / folder type stay out of the edit entirely.
        dlg.cust_fields[0].set_text("Family Photos");
        dlg.cust_edited[0] = true;
        dlg.cust_edited[2] = true;
        let edit = dlg.pending_cust_edit().unwrap().unwrap();
        assert_eq!(edit.display_name, Some(Some("Family Photos".into())));
        assert_eq!(edit.info_tip, None);
        assert_eq!(edit.icon, Some(None));
        assert_eq!(edit.folder_type, None);
        assert!(dlg.dirty());
        // Icon parses path,index; comma-in-path and bad folder
        // type tokens are refused before any write.
        dlg.cust_fields[2].set_text("icons\\family.ico,2");
        let edit = dlg.pending_cust_edit().unwrap().unwrap();
        assert_eq!(edit.icon, Some(Some(("icons\\family.ico".into(), 2))));
        dlg.cust_fields[2].set_text("my,icon.ico");
        assert!(dlg.pending_cust_edit().is_err());
        dlg.cust_fields[2].set_text("");
        dlg.cust_fields[3].set_text("Pictures;evil");
        dlg.cust_edited[3] = true;
        assert!(dlg.pending_cust_edit().is_err());
        // Restore defaults clears non-empty fields as edits.
        dlg.cust_restore_defaults();
        assert_eq!(dlg.cust_fields[0].text(), "");
        assert!(dlg.cust_edited[0]);
    }

    #[test]
    fn chief1241_customize_round_trip_and_listing_label() {
        let dir = std::env::temp_dir().join(format!("crabby-cust-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let folder = dir.join("IMG_2026");
        std::fs::create_dir_all(&folder).unwrap();
        // Resource display name + unknown key must survive an
        // unrelated edit untouched.
        std::fs::write(
            folder.join("desktop.ini"),
            "[.ShellClassInfo]\nLocalizedResourceName=@shell32.dll,-21779\nCustomKey=keepme\n",
        )
        .unwrap();
        let mut app = App::new();
        app.refresh_folder_custom_cache(&dir, std::slice::from_ref(&folder));
        let entry = Entry::from_path(&folder).unwrap();
        // Resource name is never faked as the listing label.
        assert_eq!(app.entry_display_name(&entry), "IMG_2026");
        assert!(!app.entry_has_custom_icon(&entry));
        app.open_properties(vec![folder.clone()], 5);
        {
            let dlg = app.properties.as_ref().unwrap();
            assert_eq!(dlg.tab, 5);
            assert!(dlg.cust_editable());
            assert_eq!(dlg.cust_fields[0].text(), "@shell32.dll,-21779");
        }
        // Edit only the info tip + icon; apply.
        if let Some(dlg) = &mut app.properties {
            dlg.cust_fields[1].set_text("Summer trip");
            dlg.cust_edited[1] = true;
            dlg.cust_fields[2].set_text("icons\\trip.ico,0");
            dlg.cust_edited[2] = true;
        }
        app.apply_properties();
        let raw = std::fs::read_to_string(folder.join("desktop.ini")).unwrap();
        assert!(
            raw.contains("LocalizedResourceName=@shell32.dll,-21779"),
            "{raw}"
        );
        assert!(raw.contains("CustomKey=keepme"), "{raw}");
        assert!(raw.contains("InfoTip=Summer trip"), "{raw}");
        assert!(raw.contains("IconResource=icons\\trip.ico,0"), "{raw}");
        assert!(!app.properties.as_ref().unwrap().cust_dirty());
        assert!(app.entry_has_custom_icon(&entry));
        // Replace the resource name with a literal: listing
        // label follows, real name untouched on disk.
        if let Some(dlg) = &mut app.properties {
            dlg.cust_fields[0].set_text("Summer 2026");
            dlg.cust_edited[0] = true;
        }
        app.apply_properties();
        assert_eq!(app.entry_display_name(&entry), "Summer 2026");
        assert!(folder.is_dir());
        // Restore defaults + Apply removes the keys.
        if let Some(dlg) = &mut app.properties {
            dlg.cust_restore_defaults();
        }
        app.apply_properties();
        let custom = crabby_core::folder_custom::read_folder_customization(&folder).unwrap();
        assert!(custom.is_empty(), "{custom:?}");
        assert_eq!(app.entry_display_name(&entry), "IMG_2026");
        assert!(!app.entry_has_custom_icon(&entry));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief0111_custom_folder_icon_decodes_and_refuses_leaving() {
        let dir = std::env::temp_dir().join(format!("crabby-icon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let folder = dir.join("Photos");
        std::fs::create_dir_all(&folder).unwrap();
        // Minimal 1x1 32-bpp ICO (red, opaque) built by hand:
        // ICONDIR + entry + DIB (40-byte header, XOR pixel, mask).
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&1i32.to_le_bytes());
        dib.extend_from_slice(&2i32.to_le_bytes()); // XOR+AND height
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 24]);
        dib.extend_from_slice(&0xffff_0000u32.to_le_bytes()); // BGRA red
        dib.extend_from_slice(&[0u8; 4]); // AND mask row
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0];
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&dib);
        std::fs::write(folder.join("family.ico"), &ico).unwrap();
        std::fs::write(
            folder.join("desktop.ini"),
            "[.ShellClassInfo]\nIconResource=family.ico,0\n",
        )
        .unwrap();
        let mut app = App::new();
        app.refresh_folder_custom_cache(&dir, std::slice::from_ref(&folder));
        let entry = Entry::from_path(&folder).unwrap();
        assert!(app.entry_has_custom_icon(&entry));
        let icon_ref = app
            .folder_custom_cache
            .get(&folder)
            .and_then(|c| c.icon.clone())
            .unwrap();
        let img = crate::decode_folder_icon_image(&folder, &icon_ref).unwrap();
        assert_eq!((img.width, img.height), (1, 1));
        assert_eq!(img.pixels, vec![0xffff_0000]);
        // Leaving-folder references never decode.
        let absolute = crabby_core::folder_custom::parse_desktop_ini(
            b"[.ShellClassInfo]\nIconResource=C:\\Icons\\family.ico,0\n",
        )
        .icon
        .unwrap();
        assert!(crate::decode_folder_icon_image(&folder, &absolute).is_none());
        // A listing rescan invalidates decoded icons for its
        // children, so an edited icon file is re-read.
        app.folder_icon_cache
            .borrow_mut()
            .insert(folder.clone(), Some(img));
        app.refresh_folder_custom_cache(&dir, std::slice::from_ref(&folder));
        assert!(!app.folder_icon_cache.borrow().contains_key(&folder));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
