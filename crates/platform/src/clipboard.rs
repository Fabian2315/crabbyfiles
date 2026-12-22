//! Clipboard logic shared by backends: target negotiation, owned-content
//! state, and the ICCCM INCR incremental-transfer state machines.
//! The X11 backend serves/consumes selections; this module is display-free.
//!
//! Ownership is multi-target: a file copy/cut owns every target a
//! paste destination might ask for (`x-special/gnome-copied-files`
//! carrying the cut effect, `text/uri-list`, plain paths as text,
//! the CrabbyFiles marker on its private target), so Nautilus /
//! Dolphin / Finder-shaped paste targets get files instead of
//! marker prose. The canonical encoders live in crabby-core's
//! `clipboard_formats`; the small encoders here exist because the
//! platform crate must not depend on core (dependency direction).

use std::path::PathBuf;

/// Targets we offer when we own the clipboard as text, in
/// preference order.
pub const OFFERED_TARGETS: [&str; 4] = [
    "TARGETS",
    "UTF8_STRING",
    "text/plain;charset=utf-8",
    "STRING",
];

/// Private target carrying the CrabbyFiles marker (exact effect).
pub const CRABBY_CLIP_TARGET: &str = "application/x-crabbyfiles-files";
/// GNOME/Nautilus copied-files target (first line copy|cut).
pub const GNOME_COPIED_FILES: &str = "x-special/gnome-copied-files";
/// Targets offered for a file copy/cut, in preference order.
pub const FILE_TARGETS: [&str; 9] = [
    "TARGETS",
    GNOME_COPIED_FILES,
    "text/uri-list",
    CRABBY_CLIP_TARGET,
    "UTF8_STRING",
    "text/plain;charset=utf-8",
    "text/plain",
    "TEXT",
    "STRING",
];

/// Hard cap on clipboard payloads we own or accept. A selection
/// owner is another process: without a cap a hostile/buggy owner
/// can stream INCR chunks (or offer a giant property) until we
/// OOM. 64 MiB covers text and ordinary images.
pub const MAX_CLIPBOARD_BYTES: usize = 64 * 1024 * 1024;
/// Cap on TARGETS entries scanned (a real owner offers a handful).
pub const MAX_OFFERED_TARGETS: usize = 1024;

/// Pick the best target to request from another owner, given what it offers.
pub fn best_target<'a>(offered: &[&'a str]) -> Option<&'a str> {
    let offered = &offered[..offered.len().min(MAX_OFFERED_TARGETS)];
    for want in [
        "UTF8_STRING",
        "text/plain;charset=utf-8",
        "text/plain",
        "STRING",
        "TEXT",
    ] {
        if let Some(found) = offered.iter().find(|&&o| o == want) {
            return Some(found);
        }
    }
    None
}

/// Whether a requested target can be served from owned text.
pub fn can_serve(target: &str) -> bool {
    OFFERED_TARGETS.contains(&target) || target == "TEXT" || target == "text/plain"
}

/// Pick the best target to request for a *file* paste: GNOME
/// first (only Linux target carrying cut), then URI list, then
/// plain text (effect lost, pastes as copy — the safe reading).
pub fn best_file_target<'a>(offered: &[&'a str]) -> Option<&'a str> {
    let offered = &offered[..offered.len().min(MAX_OFFERED_TARGETS)];
    for want in [
        GNOME_COPIED_FILES,
        CRABBY_CLIP_TARGET,
        "text/uri-list",
        "UTF8_STRING",
        "text/plain;charset=utf-8",
        "text/plain",
        "STRING",
        "TEXT",
    ] {
        // Exact target identity: a padded or parameter-carrying
        // second spelling is a different atom, and interpreting
        // its payload as the canonical target is a false claim.
        if let Some(found) = offered.iter().find(|&&o| o == want) {
            return Some(found);
        }
    }
    None
}

/// Marker text for a file copy/cut (crabby-core parses this).
pub fn encode_marker(paths: &[PathBuf], cut: bool) -> String {
    let mut out = format!(
        "crabbyfiles-clipboard-v1:{}",
        if cut { "cut" } else { "copy" }
    );
    for path in paths {
        out.push('\n');
        out.push_str(&path.display().to_string());
    }
    out
}

/// GNOME copied-files payload: `copy|cut` then file URIs.
pub fn encode_gnome_copied_files(paths: &[PathBuf], cut: bool) -> String {
    let mut out = String::from(if cut { "cut\n" } else { "copy\n" });
    out.push_str(&crate::dnd::encode_uri_list(paths).replace("\r\n", "\n"));
    out
}

/// Windows `CF_HDROP` bytes (DROPFILES + UTF-16LE path list).
pub fn encode_cf_hdrop(paths: &[PathBuf]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(&1i32.to_le_bytes()); // fWide
    for path in paths.iter().take(crate::dnd::MAX_DROP_PATHS) {
        // Skip identities a strict receiver drops or rewrites:
        // non-UTF-8 (lossy display), control/format chars, and
        // paths past the decoder's per-path cap.
        let Some(text) = path.to_str() else { continue };
        if text.is_empty()
            || text.encode_utf16().count() > 32_768
            || text
                .chars()
                .any(|c| c.is_control() || crate::dnd::is_format_char(c))
        {
            continue;
        }
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Decode `CF_HDROP` paths (wide or ANSI), capped, never panics.
pub fn decode_cf_hdrop_paths(data: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if data.len() < 20 || data.len() > MAX_CLIPBOARD_BYTES {
        return out;
    }
    let offset = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    if offset < 20 {
        return out; // body must not reinterpret the header
    }
    let wide = i32::from_le_bytes(data[16..20].try_into().unwrap()) != 0;
    let Some(body) = data.get(offset..) else {
        return out;
    };
    // The list must end with an empty entry and carry nothing but
    // NUL padding after it: a truncated list must not paste as if
    // complete (parity with windows_drag::decode_cf_hdrop).
    let clean = |text: &str| {
        !text
            .chars()
            .any(|c| c.is_control() || crate::dnd::is_format_char(c))
    };
    if wide {
        if body.len() % 2 != 0 {
            return Vec::new();
        }
        let mut current: Vec<u16> = Vec::new();
        let mut oversize = false;
        let mut terminated = false;
        for pair in body.chunks_exact(2) {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            if terminated {
                if unit != 0 {
                    return Vec::new(); // garbage after terminator
                }
                continue;
            }
            if unit == 0 {
                if current.is_empty() && !oversize {
                    terminated = true;
                    continue;
                }
                // Oversize paths are dropped whole (truncation
                // would name a different file); lone surrogates
                // are dropped, not lossily rewritten with FFFD.
                if !oversize && out.len() < crate::dnd::MAX_DROP_PATHS {
                    if let Ok(text) = String::from_utf16(&current) {
                        if clean(&text) {
                            out.push(PathBuf::from(text));
                        }
                    }
                }
                current.clear();
                oversize = false;
            } else if current.len() < 32_768 {
                current.push(unit);
            } else {
                oversize = true;
            }
        }
        if !terminated {
            return Vec::new();
        }
    } else {
        // Empty entry = double NUL (a lone trailing NUL only ends
        // the last path); a single NUL alone is the empty list.
        if body.is_empty() || (body != [0] && !body.ends_with(&[0, 0])) {
            return Vec::new();
        }
        let mut terminated = false;
        for chunk in body.split(|&b| b == 0) {
            if terminated {
                if !chunk.is_empty() {
                    return Vec::new(); // garbage after terminator
                }
                continue;
            }
            if chunk.is_empty() {
                terminated = true;
                continue;
            }
            if chunk.len() <= 32_768 && out.len() < crate::dnd::MAX_DROP_PATHS {
                if let Ok(text) = std::str::from_utf8(chunk) {
                    if clean(text) {
                        out.push(PathBuf::from(text));
                    }
                }
            }
        }
        if !terminated {
            return Vec::new();
        }
    }
    out
}

/// Owned clipboard content state (what we serve on SelectionRequest).
/// Multi-target: `entries` is the exact target/bytes map; text
/// ownership fills the text targets, file ownership fills every
/// file target at once.
#[derive(Clone, Debug, Default)]
pub struct OwnedClipboard {
    text: Option<String>,
    files: Option<(Vec<PathBuf>, bool)>,
    entries: Vec<(&'static str, Vec<u8>)>,
}

impl OwnedClipboard {
    pub fn new() -> Self {
        Self::default()
    }
    /// Own `text`; oversize text is refused (and previous content
    /// cleared, so we never serve stale text the caller believes
    /// it replaced). Returns whether it was accepted.
    pub fn try_set(&mut self, text: String) -> bool {
        if text.len() > MAX_CLIPBOARD_BYTES {
            self.clear();
            return false;
        }
        self.files = None;
        self.entries = [
            "UTF8_STRING",
            "text/plain;charset=utf-8",
            "text/plain",
            "TEXT",
            "STRING",
        ]
        .iter()
        .map(|name| (*name, text.as_bytes().to_vec()))
        .collect();
        self.text = Some(text);
        true
    }
    pub fn set(&mut self, text: String) {
        let _ = self.try_set(text);
    }
    /// Own a file copy/cut under every file target. Relative or
    /// empty paths are refused per-path (they cannot round-trip
    /// as file URIs); an all-refused or oversize offer clears
    /// previous content and returns false.
    pub fn set_files(&mut self, paths: &[PathBuf], cut: bool) -> bool {
        let accepted: Vec<PathBuf> = paths
            .iter()
            .filter(|p| {
                let raw = p.display().to_string();
                !raw.is_empty() && !raw.contains('\0') && raw.len() <= 32_768 && p.is_absolute()
            })
            .take(crate::dnd::MAX_DROP_PATHS)
            .cloned()
            .collect();
        if accepted.is_empty() {
            self.clear();
            return false;
        }
        let plain = accepted
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let line_safe = accepted
            .iter()
            .all(|p| !p.display().to_string().contains(['\n', '\r']));
        let mut entries: Vec<(&'static str, Vec<u8>)> = vec![
            (
                GNOME_COPIED_FILES,
                encode_gnome_copied_files(&accepted, cut).into_bytes(),
            ),
            (
                "text/uri-list",
                crate::dnd::encode_uri_list(&accepted).into_bytes(),
            ),
        ];
        if line_safe {
            entries.push((
                CRABBY_CLIP_TARGET,
                encode_marker(&accepted, cut).into_bytes(),
            ));
            for name in [
                "UTF8_STRING",
                "text/plain;charset=utf-8",
                "text/plain",
                "TEXT",
                "STRING",
            ] {
                entries.push((name, plain.as_bytes().to_vec()));
            }
        }
        if entries.iter().map(|(_, b)| b.len()).sum::<usize>() > MAX_CLIPBOARD_BYTES {
            self.clear();
            return false;
        }
        self.text = Some(plain);
        self.files = Some((accepted, cut));
        self.entries = entries;
        true
    }
    pub fn clear(&mut self) {
        self.text = None;
        self.files = None;
        self.entries.clear();
    }
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }
    /// Owned files and cut flag, when file ownership is active.
    pub fn files(&self) -> Option<(&[PathBuf], bool)> {
        self.files
            .as_ref()
            .map(|(paths, cut)| (paths.as_slice(), *cut))
    }
    pub fn owns(&self) -> bool {
        !self.entries.is_empty()
    }
    /// Target names currently offered, TARGETS first.
    pub fn targets(&self) -> Vec<&'static str> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut names = vec!["TARGETS"];
        names.extend(self.entries.iter().map(|(name, _)| *name));
        names
    }

    /// Bytes to serve for a target, or None to refuse the conversion.
    /// TARGETS is served by the backend as an atom list, not bytes.
    pub fn serve(&self, target: &str) -> Option<Vec<u8>> {
        if target == "TARGETS" {
            return None;
        }
        // Exact match only: essence matching served UTF-8 bytes
        // under a foreign-charset claim (text/plain;charset=
        // iso-8859-1) and under padded second spellings. Both
        // text/plain and text/plain;charset=utf-8 are owned
        // entries, so no aliasing is needed.
        self.entries
            .iter()
            .find(|(name, _)| *name == target)
            .map(|(_, bytes)| bytes.clone())
    }
}

/// Payloads larger than this are served via INCR instead of one property
/// change (ICCCM: owners must use INCR when the data exceeds the server's
/// maximum request length; 256 KiB is safely below every server's limit
/// while keeping ordinary pastes single-shot).
pub const INCR_THRESHOLD: usize = 256 * 1024;
/// Bytes per INCR chunk.
pub const INCR_CHUNK: usize = 64 * 1024;

/// Sending side of an INCR transfer. The owner first sets the property to
/// type INCR with the total size, then, each time the requestor deletes
/// the property, replaces it with the next chunk; a zero-length chunk
/// ends the transfer.
#[derive(Clone, Debug)]
pub struct IncrSender {
    data: Vec<u8>,
    offset: usize,
    sent_final: bool,
}

impl IncrSender {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            offset: 0,
            sent_final: false,
        }
    }
    /// Total size to announce in the initial INCR property.
    pub fn total(&self) -> usize {
        self.data.len()
    }
    /// Next chunk to write, or `None` once the terminating empty chunk
    /// has been handed out.
    pub fn next_chunk(&mut self) -> Option<&[u8]> {
        if self.sent_final {
            return None;
        }
        if self.offset >= self.data.len() {
            self.sent_final = true;
            return Some(&[]);
        }
        let end = (self.offset + INCR_CHUNK).min(self.data.len());
        let chunk = &self.data[self.offset..end];
        self.offset = end;
        Some(chunk)
    }
    pub fn is_done(&self) -> bool {
        self.sent_final
    }
}

/// Receiving side of an INCR transfer: append chunks as they arrive;
/// an empty chunk completes the transfer.
#[derive(Clone, Debug, Default)]
pub struct IncrReceiver {
    data: Vec<u8>,
    done: bool,
    failed: bool,
    /// Total announced by the owner in the INCR property, when the
    /// backend read it. Chunks beyond it are a protocol violation.
    expected: Option<usize>,
}

impl IncrReceiver {
    pub fn new() -> Self {
        Self::default()
    }
    /// Receiver that also enforces the owner's announced total:
    /// an announced total over the cap fails immediately, and
    /// delivering more (or finishing with less) fails the transfer
    /// instead of delivering truncated/overlong data as complete.
    pub fn with_expected_total(expected: usize) -> Self {
        Self {
            failed: expected > MAX_CLIPBOARD_BYTES,
            expected: Some(expected),
            ..Self::default()
        }
    }
    /// Append one chunk. Returns true when the transfer is
    /// complete (terminator seen) *or* has failed; check
    /// [`Self::is_failed`] to tell them apart. Oversize data is
    /// dropped as it arrives so memory stays capped.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        if self.done || self.failed {
            return true;
        }
        if chunk.is_empty() {
            if self.expected.is_some_and(|e| e != self.data.len()) {
                self.failed = true;
                self.data = Vec::new();
            } else {
                self.done = true;
            }
            return true;
        }
        let over_cap = self.data.len().saturating_add(chunk.len()) > MAX_CLIPBOARD_BYTES;
        let over_expected = self
            .expected
            .is_some_and(|e| self.data.len().saturating_add(chunk.len()) > e);
        if over_cap || over_expected {
            self.failed = true;
            self.data = Vec::new();
            return true;
        }
        self.data.extend_from_slice(chunk);
        false
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
    pub fn is_failed(&self) -> bool {
        self.failed
    }
    pub fn len(&self) -> usize {
        self.data.len()
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    /// Received bytes; empty when the transfer failed.
    pub fn into_data(self) -> Vec<u8> {
        if self.failed {
            Vec::new()
        } else {
            self.data
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_negotiation() {
        assert_eq!(best_target(&["STRING", "UTF8_STRING"]), Some("UTF8_STRING"));
        assert_eq!(best_target(&["text/plain"]), Some("text/plain"));
        assert_eq!(best_target(&["image/png"]), None);
        assert!(can_serve("UTF8_STRING") && can_serve("TARGETS") && !can_serve("image/png"));
    }

    #[test]
    fn owned_state() {
        let mut c = OwnedClipboard::new();
        assert!(!c.owns() && c.serve("UTF8_STRING").is_none());
        c.set("hello".into());
        assert!(c.owns());
        assert_eq!(c.serve("UTF8_STRING"), Some(b"hello".to_vec()));
        assert_eq!(c.serve("TARGETS"), None); // atom list, handled by backend
        assert_eq!(c.serve("image/png"), None);
        c.clear();
        assert!(!c.owns());
    }

    #[test]
    fn incr_round_trip() {
        // Just over a chunk boundary, plus an exact-multiple size.
        for size in [INCR_CHUNK + 1, INCR_CHUNK * 3, 1, 0] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut sender = IncrSender::new(data.clone());
            assert_eq!(sender.total(), size);
            let mut receiver = IncrReceiver::new();
            let mut chunks = 0;
            while let Some(chunk) = sender.next_chunk() {
                assert!(chunk.len() <= INCR_CHUNK);
                chunks += 1;
                if receiver.push(chunk) {
                    break;
                }
            }
            assert!(receiver.is_done() && sender.is_done());
            assert_eq!(receiver.into_data(), data);
            // Full chunks + terminator (a partial chunk still needs one).
            assert_eq!(chunks, size.div_ceil(INCR_CHUNK) + 1);
            assert!(sender.next_chunk().is_none());
        }
    }

    #[test]
    fn incr_receiver_caps_and_expected_total() {
        let mut r = IncrReceiver::with_expected_total(5);
        assert!(!r.push(b"ab"));
        assert!(r.push(b"cdef")); // over announced total -> fail
        assert!(r.is_failed() && !r.is_done());
        assert!(r.into_data().is_empty());
        let mut r = IncrReceiver::with_expected_total(5);
        assert!(!r.push(b"ab"));
        assert!(r.push(b"")); // terminator early -> fail, not truncated paste
        assert!(r.is_failed());
        let mut r = IncrReceiver::with_expected_total(MAX_CLIPBOARD_BYTES + 1);
        assert!(r.is_failed());
        assert!(r.push(b"x"));
        // Unannounced stream is still capped (simulate with a
        // chunk that would cross the cap without allocating it:
        // expected-total path above covers the arithmetic; here a
        // small receiver accepts then terminates normally).
        let mut r = IncrReceiver::new();
        assert!(!r.push(b"hello"));
        assert!(r.push(b""));
        assert!(r.is_done() && !r.is_failed());
        assert_eq!(r.into_data(), b"hello");
        // Chunks after terminator are ignored.
        let mut r = IncrReceiver::new();
        assert!(r.push(b""));
        assert!(r.push(b"late"));
        assert!(r.into_data().is_empty());
    }

    #[test]
    fn owned_oversize_refused_and_targets_capped() {
        let mut c = OwnedClipboard::new();
        assert!(c.try_set("ok".into()));
        assert!(!c.try_set("x".repeat(MAX_CLIPBOARD_BYTES + 1)));
        assert!(!c.owns());
        let many: Vec<&str> = std::iter::repeat_n("image/png", MAX_OFFERED_TARGETS + 10)
            .chain(["UTF8_STRING"])
            .collect();
        assert_eq!(best_target(&many), None); // beyond scan cap
    }

    #[test]
    fn owned_files_multi_target() {
        let mut c = OwnedClipboard::new();
        #[cfg(not(windows))]
        let paths = vec![
            PathBuf::from("/tmp/a b.txt"),
            PathBuf::from("relative.txt"),
            PathBuf::from("/tmp/c.txt"),
        ];
        #[cfg(windows)]
        let paths = vec![
            PathBuf::from(r"C:\tmp\a b.txt"),
            PathBuf::from("relative.txt"),
            PathBuf::from(r"C:\tmp\c.txt"),
        ];
        assert!(c.set_files(&paths, true));
        assert_eq!(c.files().map(|(p, cut)| (p.len(), cut)), Some((2, true)));
        let targets = c.targets();
        assert_eq!(targets[0], "TARGETS");
        assert!(targets.contains(&GNOME_COPIED_FILES));
        assert!(targets.contains(&"text/uri-list"));
        assert!(targets.contains(&CRABBY_CLIP_TARGET));
        // Cut rides the GNOME target; plain text is plain paths.
        let gnome = String::from_utf8(c.serve(GNOME_COPIED_FILES).unwrap()).unwrap();
        #[cfg(not(windows))]
        {
            assert!(gnome.starts_with("cut\nfile:///tmp/a%20b.txt"), "{gnome}");
            assert_eq!(
                c.serve("UTF8_STRING"),
                Some(b"/tmp/a b.txt\n/tmp/c.txt".to_vec())
            );
        }
        #[cfg(windows)]
        {
            assert!(
                gnome.starts_with("cut\nfile:///C:/tmp/a%20b.txt"),
                "{gnome}"
            );
            assert_eq!(
                c.serve("UTF8_STRING"),
                Some(b"C:\\tmp\\a b.txt\nC:\\tmp\\c.txt".to_vec())
            );
        }
        let marker = String::from_utf8(c.serve(CRABBY_CLIP_TARGET).unwrap()).unwrap();
        assert!(marker.starts_with("crabbyfiles-clipboard-v1:cut\n"));
        assert!(c.serve("image/png").is_none());
        assert!(c.serve("TARGETS").is_none()); // atom list, backend-served
        assert_eq!(
            best_file_target(&["text/plain", "text/uri-list", GNOME_COPIED_FILES]),
            Some(GNOME_COPIED_FILES)
        );
        // Text ownership replaces file ownership completely.
        c.set("hello".into());
        assert!(c.files().is_none());
        assert!(c.serve(GNOME_COPIED_FILES).is_none());
        assert_eq!(c.serve("UTF8_STRING"), Some(b"hello".to_vec()));
        // All-relative offer refused and cleared.
        assert!(!c.set_files(&[PathBuf::from("rel.txt")], false));
        assert!(!c.owns());
    }

    #[test]
    fn cf_hdrop_platform_round_trip() {
        let paths = vec![PathBuf::from("C:\\a\\b.txt"), PathBuf::from("D:\\c d.txt")];
        let bytes = encode_cf_hdrop(&paths);
        assert_eq!(decode_cf_hdrop_paths(&bytes), paths);
        assert!(decode_cf_hdrop_paths(&[0; 4]).is_empty());
        assert!(decode_cf_hdrop_paths(&bytes[..24]).len() <= 1);
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    fn hdrop(offset: u32, wide: bool, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&offset.to_le_bytes());
        v.extend_from_slice(&[0; 12]);
        v.extend_from_slice(&(wide as i32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }
    #[test]
    fn proof40_hdrop_header_offset_truncation_and_lossy_refused() {
        // Offset inside the 20-byte header reinterprets header as paths.
        assert!(decode_cf_hdrop_paths(&hdrop(4, false, b"/etc/passwd\0\0")).is_empty());
        // Oversize wide path dropped whole, never truncated to a
        // different (existing) file identity.
        let mut body = Vec::new();
        for _ in 0..40_000 {
            body.extend_from_slice(&('a' as u16).to_le_bytes());
        }
        body.extend_from_slice(&[0, 0, 0, 0]);
        assert!(decode_cf_hdrop_paths(&hdrop(20, true, &body)).is_empty());
        // Lone surrogate / invalid UTF-8 identities dropped, not FFFD.
        let body = [0x00, 0xD8, 0, 0, 0, 0];
        assert!(decode_cf_hdrop_paths(&hdrop(20, true, &body)).is_empty());
        assert!(decode_cf_hdrop_paths(&hdrop(20, false, b"/tmp/\xff\0\0")).is_empty());
        assert_eq!(
            decode_cf_hdrop_paths(&hdrop(20, false, b"/tmp/a\0\0")),
            vec![PathBuf::from("/tmp/a")]
        );
    }
}

#[cfg(test)]
mod proof52_tests {
    use super::*;
    fn hdrop(wide: bool, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&20u32.to_le_bytes());
        v.extend_from_slice(&[0; 12]);
        v.extend_from_slice(&(wide as i32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }
    fn wide_body(paths: &[&str], terminate: bool) -> Vec<u8> {
        let mut body = Vec::new();
        for p in paths {
            for u in p.encode_utf16() {
                body.extend_from_slice(&u.to_le_bytes());
            }
            body.extend_from_slice(&[0, 0]);
        }
        if terminate {
            body.extend_from_slice(&[0, 0]);
        }
        body
    }
    #[test]
    fn proof52_hdrop_truncated_or_dirty_list_refused() {
        // No final empty entry: a truncated list must not paste as
        // if complete (parity with windows_drag decode_cf_hdrop).
        assert!(decode_cf_hdrop_paths(&hdrop(true, &wide_body(&["C:\\a"], false))).is_empty());
        assert!(decode_cf_hdrop_paths(&hdrop(false, b"/tmp/a\0")).is_empty());
        // Odd trailing byte / garbage after the terminator.
        let mut body = wide_body(&["C:\\a"], true);
        body.push(0x41);
        assert!(decode_cf_hdrop_paths(&hdrop(true, &body)).is_empty());
        let mut body = wide_body(&["C:\\a"], true);
        body.extend_from_slice(&wide_body(&["C:\\b"], true));
        assert!(decode_cf_hdrop_paths(&hdrop(true, &body)).is_empty());
        // Control/format characters never reach file operations.
        assert!(decode_cf_hdrop_paths(&hdrop(true, &wide_body(&["C:\\a\nb"], true))).is_empty());
        assert!(
            decode_cf_hdrop_paths(&hdrop(true, &wide_body(&["C:\\\u{202e}evil"], true))).is_empty()
        );
        assert!(decode_cf_hdrop_paths(&hdrop(false, b"/tmp/a\tb\0\0")).is_empty());
        // Well-formed still decodes.
        assert_eq!(
            decode_cf_hdrop_paths(&hdrop(true, &wide_body(&["C:\\a"], true))),
            vec![PathBuf::from("C:\\a")]
        );
    }
    #[test]
    fn proof52_encode_hdrop_skips_unroundtrippable_paths() {
        let ok = PathBuf::from("C:\\ok");
        let paths = vec![
            PathBuf::from("C:\\a\nb"),
            PathBuf::from("C:\\\u{202e}evil"),
            PathBuf::from("x".repeat(40_000)),
            ok.clone(),
        ];
        assert_eq!(decode_cf_hdrop_paths(&encode_cf_hdrop(&paths)), vec![ok]);
    }
}

#[cfg(test)]
mod proof125_tests {
    use super::*;
    #[test]
    fn proof125_clipboard_target_exact_identity() {
        let mut c = OwnedClipboard::new();
        c.set("hello".into());
        // Exact offered targets still serve.
        assert_eq!(c.serve("text/plain"), Some(b"hello".to_vec()));
        assert_eq!(c.serve("text/plain;charset=utf-8"), Some(b"hello".to_vec()));
        // Essence matching served UTF-8 bytes under a foreign
        // charset claim and under padded second spellings.
        assert_eq!(c.serve("text/plain;charset=iso-8859-1"), None);
        assert_eq!(c.serve(" text/plain "), None);
        assert_eq!(c.serve("text/plain;"), None);
        assert_eq!(best_file_target(&[" text/uri-list"]), None);
        assert_eq!(best_file_target(&["text/uri-list;charset=utf-8"]), None);
        assert_eq!(best_file_target(&["text/uri-list"]), Some("text/uri-list"));
    }
}
