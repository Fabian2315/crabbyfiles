//! Leap-7 multi-format bundle packaging/verification,
//! three-way sync-conflict resolution, and transformation
//! recipe validation.
//!
//! A *bundle* is a portable, self-describing package of a
//! few clipboard entries in several representations (plain,
//! HTML-escaped, Markdown-quoted), with a manifest carrying
//! per-representation checksums so a receiver can verify
//! integrity before importing anything. It is a planner /
//! codec, not a transport: nothing here sends, writes or
//! imports. Unpacking yields candidates the existing import
//! planner can judge; it never touches a [`History`].
//!
//! Privacy: effective-sensitive entries are refused at pack
//! time (flag OR re-detection), and sensitive-looking
//! payloads are refused at unpack/verify time, so a bundle
//! cannot be used to smuggle a secret past the export rules
//! or to probe whether one is present. Manifests carry ids,
//! kinds, sizes and checksums of non-sensitive payloads only.
//!
//! Checksums are FNV-1a-64 plus CRC-32: integrity against
//! corruption/truncation, explicitly *not* authentication —
//! anyone can recompute them, and the docs say so wherever a
//! bundle is described.
//!
//! Hostile-input hardening: bundle bytes, entry counts,
//! representation counts, line lengths and recipe graphs are
//! all bounded; parsing never slices at non-char boundaries
//! and never trusts a declared length over the actual input.

use crate::model::{classify, looks_sensitive, Entry, EntryKind, MAX_ENTRY_BYTES};
use crate::transform::{parse_pipeline, Transform};
use std::collections::{HashMap, HashSet};

/// Entries in one bundle.
pub const MAX_BUNDLE_ENTRIES: usize = 256;
/// Representations per entry (plain/html/markdown today).
pub const MAX_BUNDLE_REPRESENTATIONS: usize = 8;
/// Total bundle text bytes accepted by parse/verify/unpack.
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
/// Payload bytes per representation.
pub const MAX_BUNDLE_PAYLOAD_BYTES: usize = 512 * 1024;
/// Recipes in one validated set / dependency graph.
pub const MAX_RECIPES: usize = 128;
/// Sync records per side in a three-way resolution.
pub const MAX_SYNC_RECORDS: usize = 10_000;

pub const BUNDLE_HEADER: &str = "crabby-clipboard-bundle 1";

// ----------------------------------------------------------------
// Checksums
// ----------------------------------------------------------------

/// FNV-1a 64-bit. Integrity only, not authentication.
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// CRC-32 (IEEE, reflected). Integrity only.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checksum {
    pub fnv1a64: u64,
    pub crc32: u32,
    pub bytes: usize,
}

impl Checksum {
    pub fn of(payload: &str) -> Self {
        Self {
            fnv1a64: fnv1a64(payload.as_bytes()),
            crc32: crc32(payload.as_bytes()),
            bytes: payload.len(),
        }
    }
    pub fn matches(&self, payload: &str) -> bool {
        *self == Self::of(payload)
    }
    fn token(&self) -> String {
        format!("{:016x}.{:08x}.{}", self.fnv1a64, self.crc32, self.bytes)
    }
    fn parse(token: &str) -> Option<Self> {
        let mut parts = token.split('.');
        let fnv = u64::from_str_radix(parts.next()?, 16).ok()?;
        let crc = u32::from_str_radix(parts.next()?, 16).ok()?;
        let bytes: usize = parts.next()?.parse().ok()?;
        if parts.next().is_some() || bytes > MAX_BUNDLE_PAYLOAD_BYTES {
            return None;
        }
        Some(Self {
            fnv1a64: fnv,
            crc32: crc,
            bytes,
        })
    }
}

// ----------------------------------------------------------------
// Bundle model + pack
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Representation {
    Plain,
    Html,
    Markdown,
}

impl Representation {
    pub fn token(self) -> &'static str {
        match self {
            Representation::Plain => "plain",
            Representation::Html => "html",
            Representation::Markdown => "markdown",
        }
    }
    pub fn mime(self) -> &'static str {
        match self {
            Representation::Plain => "text/plain",
            Representation::Html => "text/html",
            Representation::Markdown => "text/markdown",
        }
    }
    fn from_token(token: &str) -> Option<Self> {
        match token {
            "plain" => Some(Representation::Plain),
            "html" => Some(Representation::Html),
            "markdown" => Some(Representation::Markdown),
            _ => None,
        }
    }
    pub const ALL: [Representation; 3] = [
        Representation::Plain,
        Representation::Html,
        Representation::Markdown,
    ];
}

#[derive(Clone, PartialEq)]
pub struct BundlePayload {
    pub representation: Representation,
    pub text: String,
    pub checksum: Checksum,
}

/// Hand-written `Debug`: payload text is clipboard
/// content and must not ride a `{:?}` into logs.
impl std::fmt::Debug for BundlePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundlePayload")
            .field("representation", &self.representation)
            .field("text_bytes", &self.text.len())
            .field("checksum", &self.checksum)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BundleEntry {
    pub id: u64,
    pub kind: EntryKind,
    pub created_unix: i64,
    pub pinned: bool,
    pub payloads: Vec<BundlePayload>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bundle {
    pub created_unix: i64,
    pub entries: Vec<BundleEntry>,
}

impl Bundle {
    pub fn total_payload_bytes(&self) -> usize {
        self.entries
            .iter()
            .flat_map(|e| &e.payloads)
            .map(|p| p.text.len())
            .fold(0usize, usize::saturating_add)
    }
    pub fn payload_count(&self) -> usize {
        self.entries.iter().map(|e| e.payloads.len()).sum()
    }
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len().saturating_add(16));
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push_str("<br>\n"),
            c => out.push(c),
        }
    }
    out
}

fn markdown_quote(text: &str) -> String {
    // Fenced block; lengthen the fence past any backtick run
    // in the payload so the payload cannot break out.
    let longest = text
        .split(|c| c != '`')
        .map(|run| run.len())
        .max()
        .unwrap_or(0);
    // No cap below the payload run: a capped fence is
    // exactly what a long backtick line breaks out of.
    // The payload byte cap bounds the fence length.
    let fence = "`".repeat(longest.saturating_add(3).max(3));
    format!("{fence}\n{text}\n{fence}")
}

fn render(entry: &Entry, representation: Representation) -> String {
    match representation {
        Representation::Plain => entry.text.clone(),
        Representation::Html => html_escape(&entry.text),
        Representation::Markdown => markdown_quote(&entry.text),
    }
}

/// Pack `entries` into a bundle with `representations` each
/// (deduplicated, order preserved; empty means plain only).
/// Sensitive entries are refused by id — the error names the
/// id, never content — and duplicate ids are refused rather
/// than silently merged.
pub fn pack_bundle(
    entries: &[Entry],
    representations: &[Representation],
    created_unix: i64,
) -> Result<Bundle, String> {
    if entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(format!(
            "{} entries; the bundle limit is {MAX_BUNDLE_ENTRIES}",
            entries.len()
        ));
    }
    if representations.len() > MAX_BUNDLE_REPRESENTATIONS {
        return Err(format!(
            "{} representations; the limit is {MAX_BUNDLE_REPRESENTATIONS}",
            representations.len()
        ));
    }
    let mut reps: Vec<Representation> = Vec::new();
    for r in representations {
        if !reps.contains(r) {
            reps.push(*r);
        }
    }
    if reps.is_empty() {
        reps.push(Representation::Plain);
    }
    let mut seen_ids: Vec<u64> = Vec::new();
    let mut bundle_entries = Vec::with_capacity(entries.len());
    let mut total = 0usize;
    for entry in entries {
        // Length first, from the size alone: a bundled
        // entry is one model entry, so its text is capped
        // at MAX_ENTRY_BYTES even though a derived
        // representation (escaped HTML, fenced Markdown)
        // may grow past it up to MAX_BUNDLE_PAYLOAD_BYTES.
        // Refusing here avoids sensitivity-scanning and
        // rendering a multi-megabyte hand-built entry, and
        // the refusal cannot double as a sensitivity
        // oracle for entries too large to bundle at all.
        if entry.text.len() > MAX_ENTRY_BYTES {
            return Err(format!(
                "entry {} payload is {} bytes; the limit is {MAX_ENTRY_BYTES}",
                entry.id,
                entry.text.len()
            ));
        }
        // Id 0 and empty/whitespace text are not model
        // entries (import would refuse both), so a bundle
        // carrying them could never round-trip.
        if entry.id == 0 {
            return Err("entry id 0 is not a model entry and cannot be bundled".into());
        }
        if entry.text.trim().is_empty() {
            return Err(format!("entry {} is empty and cannot be bundled", entry.id));
        }
        if entry.is_sensitive() {
            return Err(format!(
                "refused: entry {} is sensitive and cannot be bundled",
                entry.id
            ));
        }
        if seen_ids.contains(&entry.id) {
            return Err(format!("duplicate entry id {} in bundle", entry.id));
        }
        seen_ids.push(entry.id);
        let mut payloads = Vec::with_capacity(reps.len());
        for &representation in &reps {
            let text = render(entry, representation);
            if text.len() > MAX_BUNDLE_PAYLOAD_BYTES {
                return Err(format!(
                    "entry {} {} payload is {} bytes; the limit is {MAX_BUNDLE_PAYLOAD_BYTES}",
                    entry.id,
                    representation.token(),
                    text.len()
                ));
            }
            // A derived representation must not become
            // sensitive-looking even when the source was not
            // (defence in depth; escaping should not do this).
            if looks_sensitive(&text) {
                return Err(format!(
                    "refused: entry {} {} payload looks sensitive",
                    entry.id,
                    representation.token()
                ));
            }
            total = total.saturating_add(text.len());
            if total > MAX_BUNDLE_BYTES {
                return Err(format!("bundle payloads exceed {MAX_BUNDLE_BYTES} bytes"));
            }
            let checksum = Checksum::of(&text);
            payloads.push(BundlePayload {
                representation,
                text,
                checksum,
            });
        }
        bundle_entries.push(BundleEntry {
            id: entry.id,
            kind: entry.kind,
            created_unix: entry.created_unix,
            pinned: entry.pinned,
            payloads,
        });
    }
    let bundle = Bundle {
        created_unix,
        entries: bundle_entries,
    };
    // Payloads at exactly the byte cap plus manifest
    // framing serialise past the cap, producing a bundle
    // its own parser rejects. Refuse at pack time.
    serialize_bundle(&bundle)?;
    Ok(bundle)
}

// ----------------------------------------------------------------
// Serialise / parse / verify / unpack
// ----------------------------------------------------------------

fn kind_token(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Url => "url",
        EntryKind::Email => "email",
        EntryKind::Path => "path",
        EntryKind::Color => "color",
        EntryKind::Number => "number",
        EntryKind::Code => "code",
        EntryKind::Text => "text",
    }
}

fn kind_from_token(token: &str) -> Option<EntryKind> {
    EntryKind::ALL.into_iter().find(|k| kind_token(*k) == token)
}

/// Do an entry's representations agree with each other
/// (and its kind with the plain payload)? `pack_bundle`
/// renders Html as the escaped plain text and Markdown
/// as its fenced form; a hand-built/forged bundle whose
/// Html payload is raw markup or whose Markdown payload
/// is a link is not a rendering of the plain payload,
/// however correct its checksums are, and a receiver
/// rendering that representation would get attacker
/// content from a bundle that verified `ok`. Without a
/// plain payload the render *shape* is checked: escaped
/// HTML (no raw markup but `<br>`) and fenced Markdown.
fn representations_agree(entry: &BundleEntry) -> bool {
    let plain = entry
        .payloads
        .iter()
        .find(|p| p.representation == Representation::Plain)
        .map(|p| p.text.as_str());
    if let Some(plain) = plain {
        if entry.kind != classify(plain) {
            return false;
        }
    }
    entry
        .payloads
        .iter()
        .all(|payload| match payload.representation {
            Representation::Plain => true,
            Representation::Html => match plain {
                Some(plain) => payload.text == html_escape(plain),
                None => html_render_shaped(&payload.text),
            },
            Representation::Markdown => match plain {
                Some(plain) => payload.text == markdown_quote(plain),
                None => markdown_render_shaped(&payload.text),
            },
        })
}

/// A bundle entry must be one model entry: id 0, an
/// empty/whitespace plain payload, or a plain payload
/// past `MAX_ENTRY_BYTES` is forged, however correct its
/// checksums are. Derived representations are not capped
/// here: escaped/fenced forms legitimately grow past the
/// entry cap, up to `MAX_BUNDLE_PAYLOAD_BYTES`. (An empty
/// HTML payload can only render an empty entry.)
fn entry_out_of_model(entry: &BundleEntry) -> bool {
    entry.id == 0
        || entry.payloads.iter().any(|p| match p.representation {
            Representation::Plain => p.text.len() > MAX_ENTRY_BYTES || p.text.trim().is_empty(),
            Representation::Html => p.text.trim().is_empty(),
            Representation::Markdown => false,
        })
}

fn html_render_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => {
                if !text[i..].starts_with("<br>") {
                    return false;
                }
                i += 4;
            }
            b'>' | b'"' | b'\'' => return false,
            b'&' => {
                let rest = &text[i..];
                let entity = ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"]
                    .iter()
                    .find(|e| rest.starts_with(**e));
                match entity {
                    Some(entity) => i += entity.len(),
                    None => return false,
                }
            }
            _ => i += 1,
        }
    }
    true
}

fn markdown_render_shaped(text: &str) -> bool {
    let Some((fence, rest)) = text.split_once('\n') else {
        return false;
    };
    if fence.len() < 3 || !fence.bytes().all(|b| b == b'`') {
        return false;
    }
    let Some(body) = rest.strip_suffix(fence).and_then(|r| r.strip_suffix('\n')) else {
        return false;
    };
    // The fence is longer than any backtick run in the
    // body, so the body cannot break out of it.
    body.split(|c| c != '`').all(|run| run.len() < fence.len())
}

/// Serialise to the line-oriented bundle format. Payloads are
/// length-prefixed in bytes and followed by exactly one
/// newline, so payloads may contain any text (including
/// lines that look like manifest lines) without escaping.
/// Fields are public, so a hand-built bundle is re-checked:
/// a sensitive payload refuses serialisation rather than
/// riding out in plaintext (`pack_bundle` already refuses
/// sensitive entries; this closes the hand-built path).
pub fn serialize_bundle(bundle: &Bundle) -> Result<String, String> {
    if bundle.entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(format!(
            "bundle has {} entries, cap is {MAX_BUNDLE_ENTRIES}",
            bundle.entries.len()
        ));
    }
    // Total payload cap first, from lengths alone: a
    // hand-built bundle of in-cap payloads must refuse
    // before sensitivity scans and before the output
    // string materialises hundreds of megabytes.
    let total_payload: usize = bundle
        .entries
        .iter()
        .flat_map(|e| &e.payloads)
        .map(|p| p.text.len())
        .fold(0usize, usize::saturating_add);
    if total_payload > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle total payload {total_payload} bytes exceeds the {MAX_BUNDLE_BYTES}-byte total cap"
        ));
    }
    // Every invariant the parser enforces is re-checked
    // here, so serialising a hand-built bundle can never
    // emit a bundle its own parser rejects (empty
    // payload lists, duplicate ids/representations,
    // checksums that do not match the payload text).
    let mut seen_ids: HashSet<u64> = HashSet::new();
    for entry in &bundle.entries {
        if !seen_ids.insert(entry.id) {
            return Err(format!("duplicate entry id {} in bundle", entry.id));
        }
        if entry_out_of_model(entry) {
            return Err(format!(
                "entry {} is not a model entry (id 0, empty, or past the {MAX_ENTRY_BYTES}-byte entry limit)",
                entry.id
            ));
        }
        if entry.payloads.is_empty() {
            return Err(format!("entry {} has no payloads", entry.id));
        }
        if entry.payloads.len() > MAX_BUNDLE_REPRESENTATIONS {
            return Err("bundle entry has too many payloads".into());
        }
        let mut seen_reps: Vec<Representation> = Vec::new();
        for payload in &entry.payloads {
            if seen_reps.contains(&payload.representation) {
                return Err(format!(
                    "duplicate {} payload for entry {}",
                    payload.representation.token(),
                    entry.id
                ));
            }
            seen_reps.push(payload.representation);
            if payload.text.len() > MAX_BUNDLE_PAYLOAD_BYTES {
                return Err("bundle payload exceeds the size cap".into());
            }
            if !payload.checksum.matches(&payload.text) {
                return Err(format!(
                    "entry {} {} payload checksum does not match its text",
                    entry.id,
                    payload.representation.token()
                ));
            }
            if looks_sensitive(&payload.text) {
                return Err("sensitive payload is refused".into());
            }
        }
        if !representations_agree(entry) {
            return Err(format!(
                "entry {} representations do not agree with each other",
                entry.id
            ));
        }
    }
    let mut out = String::new();
    out.push_str(BUNDLE_HEADER);
    out.push('\n');
    out.push_str(&format!("created {}\n", bundle.created_unix));
    out.push_str(&format!("entries {}\n", bundle.entries.len()));
    for entry in &bundle.entries {
        out.push_str(&format!(
            "entry {} {} {} {}\n",
            entry.id,
            kind_token(entry.kind),
            entry.created_unix,
            if entry.pinned { 1 } else { 0 }
        ));
        for payload in &entry.payloads {
            out.push_str(&format!(
                "payload {} {} {}\n",
                payload.representation.token(),
                payload.checksum.token(),
                payload.text.len()
            ));
            out.push_str(&payload.text);
            out.push('\n');
        }
        out.push_str("end-entry\n");
    }
    out.push_str("end-bundle\n");
    if out.len() > MAX_BUNDLE_BYTES {
        return Err("serialised bundle exceeds the size cap".into());
    }
    Ok(out)
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        if self.pos >= self.text.len() {
            return Err("unexpected end of bundle".into());
        }
        let rest = &self.text[self.pos..];
        let end = rest.find('\n').ok_or("unterminated line in bundle")?;
        if end > 4096 {
            return Err("manifest line too long".into());
        }
        let line = &rest[..end];
        self.pos += end + 1;
        Ok(line.strip_suffix('\r').unwrap_or(line))
    }
    fn take_bytes(&mut self, n: usize) -> Result<&'a str, String> {
        if n > MAX_BUNDLE_PAYLOAD_BYTES {
            return Err(format!("declared payload {n} bytes exceeds the limit"));
        }
        let end = self.pos.checked_add(n).ok_or("payload length overflow")?;
        if end > self.text.len() {
            return Err("payload extends past end of bundle".into());
        }
        let slice = self
            .text
            .get(self.pos..end)
            .ok_or("payload is not on a character boundary")?;
        // Exactly one framing newline must follow.
        if self.text.as_bytes().get(end) != Some(&b'\n') {
            return Err("payload framing newline missing".into());
        }
        self.pos = end + 1;
        Ok(slice)
    }
}

/// Parse a bundle. Structural errors only; checksum and
/// sensitivity checks live in [`verify_bundle`] so a caller
/// can inspect a damaged bundle's manifest. Declared counts
/// and lengths are never trusted over the actual input.
pub fn parse_bundle(text: &str) -> Result<Bundle, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle is {} bytes; the limit is {MAX_BUNDLE_BYTES}",
            text.len()
        ));
    }
    let mut cur = Cursor { text, pos: 0 };
    if cur.line()? != BUNDLE_HEADER {
        return Err("not a crabby-clipboard bundle (bad header)".into());
    }
    let created_line = cur.line()?;
    let created_unix: i64 = created_line
        .strip_prefix("created ")
        .and_then(|v| v.parse().ok())
        .ok_or("bad created line")?;
    let entries_line = cur.line()?;
    let declared: usize = entries_line
        .strip_prefix("entries ")
        .and_then(|v| v.parse().ok())
        .ok_or("bad entries line")?;
    if declared > MAX_BUNDLE_ENTRIES {
        return Err(format!(
            "declared {declared} entries; the limit is {MAX_BUNDLE_ENTRIES}"
        ));
    }
    let mut entries = Vec::with_capacity(declared);
    let mut seen_ids: Vec<u64> = Vec::new();
    for _ in 0..declared {
        let line = cur.line()?;
        let mut parts = line.split_whitespace();
        if parts.next() != Some("entry") {
            return Err("expected entry line".into());
        }
        let id: u64 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or("bad entry id")?;
        if id == 0 {
            return Err("entry id 0 is not a model entry".into());
        }
        if seen_ids.contains(&id) {
            return Err(format!("duplicate entry id {id} in bundle"));
        }
        seen_ids.push(id);
        let kind = parts
            .next()
            .and_then(kind_from_token)
            .ok_or("bad entry kind")?;
        let entry_created: i64 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or("bad entry created time")?;
        let pinned = match parts.next() {
            Some("0") => false,
            Some("1") => true,
            _ => return Err("bad entry pinned flag".into()),
        };
        if parts.next().is_some() {
            return Err("trailing data on entry line".into());
        }
        let mut payloads = Vec::new();
        loop {
            let line = cur.line()?;
            if line == "end-entry" {
                break;
            }
            let mut parts = line.split_whitespace();
            if parts.next() != Some("payload") {
                return Err("expected payload or end-entry line".into());
            }
            let representation = parts
                .next()
                .and_then(Representation::from_token)
                .ok_or("bad representation token")?;
            if payloads
                .iter()
                .any(|p: &BundlePayload| p.representation == representation)
            {
                return Err(format!(
                    "duplicate {} payload for entry {id}",
                    representation.token()
                ));
            }
            let checksum = parts
                .next()
                .and_then(Checksum::parse)
                .ok_or("bad payload checksum")?;
            let declared_len: usize = parts
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or("bad payload length")?;
            if parts.next().is_some() {
                return Err("trailing data on payload line".into());
            }
            if declared_len != checksum.bytes {
                return Err("payload length disagrees with checksum".into());
            }
            let payload_text = cur.take_bytes(declared_len)?.to_string();
            payloads.push(BundlePayload {
                representation,
                text: payload_text,
                checksum,
            });
            if payloads.len() > MAX_BUNDLE_REPRESENTATIONS {
                return Err(format!(
                    "entry {id} has more than {MAX_BUNDLE_REPRESENTATIONS} payloads"
                ));
            }
        }
        if payloads.is_empty() {
            return Err(format!("entry {id} has no payloads"));
        }
        // The plain payload is the entry text itself:
        // past the model cap, or empty/whitespace, it is
        // not an entry import could ever accept. Derived
        // payloads keep the larger payload cap.
        if payloads.iter().any(|p| match p.representation {
            Representation::Plain => p.text.len() > MAX_ENTRY_BYTES || p.text.trim().is_empty(),
            Representation::Html => p.text.trim().is_empty(),
            Representation::Markdown => false,
        }) {
            return Err(format!(
                "entry {id} plain payload is empty or past the {MAX_ENTRY_BYTES}-byte entry limit"
            ));
        }
        entries.push(BundleEntry {
            id,
            kind,
            created_unix: entry_created,
            pinned,
            payloads,
        });
    }
    if cur.line()? != "end-bundle" {
        return Err("missing end-bundle line".into());
    }
    if !cur.text[cur.pos..].trim().is_empty() {
        return Err("trailing data after end-bundle".into());
    }
    Ok(Bundle {
        created_unix,
        entries,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct BundleVerification {
    pub entries: usize,
    pub payloads: usize,
    pub total_payload_bytes: usize,
    /// Entry ids whose payloads failed checksum, in bundle
    /// order. Empty means intact.
    pub corrupted_entry_ids: Vec<u64>,
    /// Entry ids with a sensitive-looking payload. Such a
    /// bundle must be refused whole, not partially imported.
    pub sensitive_entry_ids: Vec<u64>,
    pub ok: bool,
}

/// Verify checksums and sensitivity of a parsed bundle.
/// `ok` requires every checksum to match and no payload to
/// look sensitive.
pub fn verify_bundle(bundle: &Bundle) -> BundleVerification {
    let mut corrupted = Vec::new();
    let mut sensitive = Vec::new();
    // Structural invariants count as corruption: a
    // hand-built bundle with empty payload lists,
    // duplicate ids, or over-cap entries/payloads must
    // not verify `ok` just because its checksums match.
    let mut seen_ids: HashSet<u64> = HashSet::new();
    // Running total: entries that push the bundle over
    // the total cap are corruption, and neither checksum
    // nor sensitivity scans run on payloads past the
    // caps (a forged bundle must not make verification
    // scan gigabytes).
    let mut total_payload = 0usize;
    for (index, entry) in bundle.entries.iter().enumerate() {
        let mut seen_reps: Vec<Representation> = Vec::new();
        let dup_rep = entry.payloads.iter().any(|p| {
            if seen_reps.contains(&p.representation) {
                true
            } else {
                seen_reps.push(p.representation);
                false
            }
        });
        total_payload = total_payload.saturating_add(
            entry
                .payloads
                .iter()
                .map(|p| p.text.len())
                .fold(0usize, usize::saturating_add),
        );
        let structural = index >= MAX_BUNDLE_ENTRIES
            || !seen_ids.insert(entry.id)
            || entry_out_of_model(entry)
            || entry.payloads.is_empty()
            || entry.payloads.len() > MAX_BUNDLE_REPRESENTATIONS
            || dup_rep
            || total_payload > MAX_BUNDLE_BYTES
            || entry
                .payloads
                .iter()
                .any(|p| p.text.len() > MAX_BUNDLE_PAYLOAD_BYTES)
            || !representations_agree(entry);
        if structural {
            corrupted.push(entry.id);
            continue;
        }
        if entry.payloads.iter().any(|p| !p.checksum.matches(&p.text)) {
            corrupted.push(entry.id);
        }
        if entry.payloads.iter().any(|p| looks_sensitive(&p.text)) {
            sensitive.push(entry.id);
        }
    }
    BundleVerification {
        entries: bundle.entries.len(),
        payloads: bundle.payload_count(),
        total_payload_bytes: bundle.total_payload_bytes(),
        ok: corrupted.is_empty() && sensitive.is_empty(),
        corrupted_entry_ids: corrupted,
        sensitive_entry_ids: sensitive,
    }
}

/// One unpacked candidate: the plain payload when present,
/// else the first payload, with its source metadata. Feed
/// these to the import planner; unpacking imports nothing.
#[derive(Clone, PartialEq)]
pub struct BundleCandidate {
    pub source_id: u64,
    pub kind: EntryKind,
    pub created_unix: i64,
    pub pinned: bool,
    pub text: String,
    pub representation: Representation,
}

/// Hand-written `Debug`: candidate text is clipboard
/// content and must not ride a `{:?}` into logs.
impl std::fmt::Debug for BundleCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleCandidate")
            .field("source_id", &self.source_id)
            .field("kind", &self.kind)
            .field("created_unix", &self.created_unix)
            .field("pinned", &self.pinned)
            .field("text_bytes", &self.text.len())
            .field("representation", &self.representation)
            .finish()
    }
}

/// Verify, then unpack. A corrupted or sensitive-looking
/// bundle is refused whole: partial import of a damaged or
/// secret-carrying package is how truncation and smuggling
/// bugs start.
pub fn unpack_bundle(text: &str) -> Result<Vec<BundleCandidate>, String> {
    let bundle = parse_bundle(text)?;
    let verification = verify_bundle(&bundle);
    if !verification.sensitive_entry_ids.is_empty() {
        return Err(format!(
            "refused: bundle carries sensitive-looking payloads for entr{} {:?}",
            if verification.sensitive_entry_ids.len() == 1 {
                "y"
            } else {
                "ies"
            },
            verification.sensitive_entry_ids
        ));
    }
    if !verification.corrupted_entry_ids.is_empty() {
        return Err(format!(
            "bundle failed checksum verification for entr{} {:?}",
            if verification.corrupted_entry_ids.len() == 1 {
                "y"
            } else {
                "ies"
            },
            verification.corrupted_entry_ids
        ));
    }
    Ok(bundle
        .entries
        .into_iter()
        .map(|entry| {
            let payload = entry
                .payloads
                .iter()
                .find(|p| p.representation == Representation::Plain)
                .unwrap_or(&entry.payloads[0]);
            BundleCandidate {
                source_id: entry.id,
                kind: entry.kind,
                created_unix: entry.created_unix,
                pinned: entry.pinned,
                text: payload.text.clone(),
                representation: payload.representation,
            }
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct BundleDiff {
    pub added_ids: Vec<u64>,
    pub removed_ids: Vec<u64>,
    /// Present in both, but some payload checksum differs.
    pub changed_ids: Vec<u64>,
    pub unchanged_ids: Vec<u64>,
}

/// Diff two bundles by entry id + payload checksums.
/// Content-free: ids only.
pub fn diff_bundles(old: &Bundle, new: &Bundle) -> BundleDiff {
    // Indexed once (first entry per id wins): rescanning
    // per entry was quadratic on hand-built bundles, and
    // duplicate ids previously reported repeatedly.
    let mut old_by_id: HashMap<u64, &BundleEntry> = HashMap::new();
    for entry in &old.entries {
        old_by_id.entry(entry.id).or_insert(entry);
    }
    let mut new_ids: HashSet<u64> = HashSet::new();
    let mut diff = BundleDiff {
        added_ids: Vec::new(),
        removed_ids: Vec::new(),
        changed_ids: Vec::new(),
        unchanged_ids: Vec::new(),
    };
    for entry in &new.entries {
        if !new_ids.insert(entry.id) {
            continue;
        }
        match old_by_id.get(&entry.id) {
            None => diff.added_ids.push(entry.id),
            Some(prev) => {
                // Over-cap hand-built payload lists are
                // never "unchanged", and skipping the
                // any-any scan keeps diff linear in the
                // entry count.
                // Text and metadata, not the checksum
                // field: a forged bundle can keep the old
                // checksum over new text, and a kind/pin/
                // timestamp change is a change.
                let same = prev.kind == entry.kind
                    && prev.pinned == entry.pinned
                    && prev.created_unix == entry.created_unix
                    && prev.payloads.len() == entry.payloads.len()
                    && entry.payloads.len() <= MAX_BUNDLE_REPRESENTATIONS
                    && entry.payloads.iter().all(|p| {
                        prev.payloads.iter().any(|q| {
                            q.representation == p.representation
                                && q.text == p.text
                                && q.checksum == p.checksum
                        })
                    });
                if same {
                    diff.unchanged_ids.push(entry.id);
                } else {
                    diff.changed_ids.push(entry.id);
                }
            }
        }
    }
    let mut removed_seen: HashSet<u64> = HashSet::new();
    for entry in &old.entries {
        if !new_ids.contains(&entry.id) && removed_seen.insert(entry.id) {
            diff.removed_ids.push(entry.id);
        }
    }
    diff
}

// ----------------------------------------------------------------
// Three-way sync-conflict resolution
// ----------------------------------------------------------------

/// Content-free sync record: identity + checksum + metadata.
/// Sensitive entries never become sync records (callers build
/// these from non-sensitive entries, as `collections::
/// sync_records` already does; the resolver additionally
/// refuses records flagged sensitive).
#[derive(Clone, Debug, PartialEq)]
pub struct SyncSide {
    pub id: u64,
    pub checksum: u64,
    pub updated_unix: i64,
    pub pinned: bool,
    pub sensitive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncResolution {
    /// Only one side changed; take that side.
    TakeLocal,
    TakeRemote,
    /// Both sides agree already (or both deleted).
    InSync,
    /// Deleted on one side, unchanged on the other.
    DeleteLocal,
    DeleteRemote,
    /// Both changed differently, or delete-vs-edit: a human
    /// (or a stated policy) must decide. Never auto-resolved
    /// silently.
    Conflict,
    /// New on one side only.
    AddLocal,
    AddRemote,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SyncDecision {
    pub id: u64,
    pub resolution: SyncResolution,
    pub reason: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SyncPlan {
    pub decisions: Vec<SyncDecision>,
    pub conflicts: usize,
    /// Records refused for being flagged sensitive, by side
    /// count only (ids of sensitive records are not echoed).
    pub refused_sensitive: usize,
}

fn index_side<'a>(side: &'a [SyncSide], name: &str) -> Result<Vec<&'a SyncSide>, String> {
    if side.len() > MAX_SYNC_RECORDS {
        return Err(format!(
            "{name} has {} records; the limit is {MAX_SYNC_RECORDS}",
            side.len()
        ));
    }
    // Hash set, not a Vec scan: duplicate checking was
    // quadratic at the 10k-record cap.
    let mut seen: HashSet<u64> = HashSet::new();
    for record in side {
        if !seen.insert(record.id) {
            return Err(format!("duplicate id {} in {name}", record.id));
        }
    }
    Ok(side.iter().collect())
}

/// Resolve `local` vs `remote` against their last common
/// `base`. Classic three-way rules: one-sided change wins,
/// identical change is in-sync, divergent change and
/// delete-vs-edit are conflicts. Pin state counts as part of
/// the record identity for change detection. Pure planner:
/// applying the plan is the caller's confirmed action.
pub fn resolve_sync(
    base: &[SyncSide],
    local: &[SyncSide],
    remote: &[SyncSide],
) -> Result<SyncPlan, String> {
    let base = index_side(base, "base")?;
    let local = index_side(local, "local")?;
    let remote = index_side(remote, "remote")?;
    fn clean<'a>(side: Vec<&'a SyncSide>, refused: &mut usize) -> Vec<&'a SyncSide> {
        side.into_iter()
            .filter(|r| {
                if r.sensitive {
                    *refused += 1;
                    false
                } else {
                    true
                }
            })
            .collect()
    }
    fn index<'a>(side: &[&'a SyncSide]) -> HashMap<u64, &'a SyncSide> {
        side.iter().map(|r| (r.id, *r)).collect()
    }
    // An id flagged sensitive on any side gets no
    // decision at all: cleaning it out of one side made
    // a withheld record indistinguishable from a
    // deletion, so the planner emitted DeleteRemote /
    // DeleteLocal (or a manufactured delete-vs-edit
    // conflict) for an entry that still exists.
    let mut sensitive_ids: Vec<u64> = base
        .iter()
        .chain(&local)
        .chain(&remote)
        .filter(|r| r.sensitive)
        .map(|r| r.id)
        .collect();
    sensitive_ids.sort_unstable();
    sensitive_ids.dedup();
    let mut refused_sensitive = 0usize;
    let base = clean(base, &mut refused_sensitive);
    let local = clean(local, &mut refused_sensitive);
    let remote = clean(remote, &mut refused_sensitive);

    let same = |a: &SyncSide, b: &SyncSide| a.checksum == b.checksum && a.pinned == b.pinned;
    // Indexed lookups: per-id linear finds over three
    // 10k-record sides were quadratic.
    let base_by_id = index(&base);
    let local_by_id = index(&local);
    let remote_by_id = index(&remote);
    let mut ids: Vec<u64> = base_by_id
        .keys()
        .chain(local_by_id.keys())
        .chain(remote_by_id.keys())
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    ids.sort_unstable();

    let mut decisions = Vec::with_capacity(ids.len());
    for id in ids {
        if sensitive_ids.binary_search(&id).is_ok() {
            continue;
        }
        let b = base_by_id.get(&id).copied();
        let l = local_by_id.get(&id).copied();
        let r = remote_by_id.get(&id).copied();
        let (resolution, reason) = match (b, l, r) {
            (None, Some(_), None) => (SyncResolution::AddLocal, "new locally"),
            (None, None, Some(_)) => (SyncResolution::AddRemote, "new remotely"),
            (None, Some(l), Some(r)) => {
                if same(l, r) {
                    (SyncResolution::InSync, "added identically on both sides")
                } else {
                    (SyncResolution::Conflict, "added differently on both sides")
                }
            }
            (Some(_), None, None) => (SyncResolution::InSync, "deleted on both sides"),
            (Some(b), Some(l), None) => {
                if same(b, l) {
                    (
                        SyncResolution::DeleteLocal,
                        "deleted remotely, unchanged locally",
                    )
                } else {
                    (SyncResolution::Conflict, "deleted remotely, edited locally")
                }
            }
            (Some(b), None, Some(r)) => {
                if same(b, r) {
                    (
                        SyncResolution::DeleteRemote,
                        "deleted locally, unchanged remotely",
                    )
                } else {
                    (SyncResolution::Conflict, "deleted locally, edited remotely")
                }
            }
            (Some(b), Some(l), Some(r)) => {
                let local_changed = !same(b, l);
                let remote_changed = !same(b, r);
                match (local_changed, remote_changed) {
                    (false, false) => (SyncResolution::InSync, "unchanged"),
                    (true, false) => (SyncResolution::TakeLocal, "changed locally only"),
                    (false, true) => (SyncResolution::TakeRemote, "changed remotely only"),
                    (true, true) => {
                        if same(l, r) {
                            (SyncResolution::InSync, "changed identically on both sides")
                        } else {
                            (
                                SyncResolution::Conflict,
                                "changed differently on both sides",
                            )
                        }
                    }
                }
            }
            (None, None, None) => unreachable!("id came from some side"),
        };
        decisions.push(SyncDecision {
            id,
            resolution,
            reason,
        });
    }
    let conflicts = decisions
        .iter()
        .filter(|d| d.resolution == SyncResolution::Conflict)
        .count();
    Ok(SyncPlan {
        decisions,
        conflicts,
        refused_sensitive,
    })
}

// ----------------------------------------------------------------
// Transformation recipe validation
// ----------------------------------------------------------------

/// A named, reusable transform pipeline with declared input
/// expectations. Recipes may depend on other recipes (run
/// first), forming a graph that must be acyclic.
#[derive(Clone, Debug, PartialEq)]
pub struct Recipe {
    pub name: String,
    /// Pipeline spec, e.g. `"trim | sort-lines | dedupe-lines"`.
    pub spec: String,
    pub depends_on: Vec<String>,
    /// Declared worst-case output/input byte ratio the author
    /// accepts; validation estimates the pipeline's ratio and
    /// warns when it exceeds this.
    pub max_expansion: f64,
}

impl Recipe {
    pub fn new(name: &str, spec: &str) -> Self {
        Self {
            name: name.to_string(),
            spec: spec.to_string(),
            depends_on: Vec::new(),
            max_expansion: 8.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeIssueKind {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecipeIssue {
    pub recipe: String,
    pub kind: RecipeIssueKind,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecipeReport {
    pub recipe: String,
    pub steps: usize,
    /// Estimated worst-case output/input ratio.
    pub estimated_expansion: f64,
    pub lossy_steps: Vec<&'static str>,
    pub issues: Vec<RecipeIssue>,
}

impl RecipeReport {
    pub fn ok(&self) -> bool {
        !self.issues.iter().any(|i| i.kind == RecipeIssueKind::Error)
    }
}

/// Rough worst-case expansion factor per transform, for
/// recipe budgeting. Deliberately pessimistic.
fn expansion_factor(step: Transform) -> f64 {
    match step {
        Transform::HexEncode => 2.0,
        Transform::Base64Encode | Transform::Base64UrlEncode => 1.4,
        Transform::UrlEncode => 3.0,
        Transform::HtmlEscape => 5.0,
        Transform::QuoteLines => 1.2,
        Transform::JsonPretty => 2.0,
        Transform::LinesToJsonArray => 1.5,
        Transform::MarkdownLink => 1.5,
        _ => 1.0,
    }
}

fn is_lossy(step: Transform) -> bool {
    matches!(
        step,
        Transform::Lowercase
            | Transform::Uppercase
            | Transform::Slugify
            | Transform::SnakeCase
            | Transform::CamelCase
            | Transform::PascalCase
            | Transform::ConstantCase
            | Transform::TitleCase
            | Transform::SentenceCase
            | Transform::StripHtml
            | Transform::DedupeLines
            | Transform::RemoveBlankLines
            | Transform::CollapseWhitespace
            | Transform::ExtractUrls
            | Transform::ExtractEmails
            | Transform::ExtractNumbers
            | Transform::ExtractIpAddresses
            | Transform::JsonMinify
    )
}

/// Pairs where the second undoes or contradicts the first:
/// legal, but almost certainly not what the author meant.
fn contradictory(a: Transform, b: Transform) -> bool {
    use Transform::*;
    matches!(
        (a, b),
        (Uppercase, Lowercase)
            | (Lowercase, Uppercase)
            | (SortLines, ReverseLines)
            | (Base64Encode, Base64Decode)
            | (Base64Decode, Base64Encode)
            | (HexEncode, HexDecode)
            | (HexDecode, HexEncode)
            | (UrlEncode, UrlDecode)
            | (UrlDecode, UrlEncode)
            | (HtmlEscape, HtmlUnescape)
            | (HtmlUnescape, HtmlEscape)
            | (JsonPretty, JsonMinify)
            | (JsonMinify, JsonPretty)
            | (JoinLines, SortLines)
    )
}

/// Validate one recipe's pipeline: parses, step count,
/// duplicate/contradictory steps, lossy steps, expansion
/// budget. Never runs the pipeline on data.
pub fn validate_recipe(recipe: &Recipe) -> RecipeReport {
    let mut issues = Vec::new();
    let mut issue = |kind: RecipeIssueKind, message: String| {
        issues.push(RecipeIssue {
            recipe: recipe.name.clone(),
            kind,
            message,
        });
    };
    if recipe.name.trim().is_empty() || recipe.name.len() > 64 {
        issue(
            RecipeIssueKind::Error,
            "recipe name must be 1-64 bytes".into(),
        );
    }
    if !recipe.max_expansion.is_finite() || recipe.max_expansion <= 0.0 {
        issue(
            RecipeIssueKind::Error,
            "max_expansion must be a positive finite number".into(),
        );
    }
    let steps = match parse_pipeline(&recipe.spec) {
        Ok(steps) => steps,
        Err(e) => {
            issue(RecipeIssueKind::Error, format!("bad pipeline spec: {e}"));
            return RecipeReport {
                recipe: recipe.name.clone(),
                steps: 0,
                estimated_expansion: 0.0,
                lossy_steps: Vec::new(),
                issues,
            };
        }
    };
    if steps.is_empty() {
        issue(RecipeIssueKind::Error, "pipeline has no steps".into());
    }
    let mut expansion = 1.0f64;
    let mut lossy = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        expansion *= expansion_factor(*step);
        if is_lossy(*step) {
            lossy.push(step.name());
        }
        if i > 0 {
            let prev = steps[i - 1];
            if prev == *step {
                issue(
                    RecipeIssueKind::Warning,
                    format!("step {} repeats {}", i + 1, step.name()),
                );
            } else if contradictory(prev, *step) {
                issue(
                    RecipeIssueKind::Warning,
                    format!(
                        "{} immediately after {} looks contradictory",
                        step.name(),
                        prev.name()
                    ),
                );
            }
        }
    }
    if !expansion.is_finite() {
        expansion = f64::MAX;
    }
    if recipe.max_expansion.is_finite()
        && recipe.max_expansion > 0.0
        && expansion > recipe.max_expansion
    {
        issue(
            RecipeIssueKind::Warning,
            format!(
                "estimated expansion {expansion:.1}x exceeds the declared {:.1}x budget",
                recipe.max_expansion
            ),
        );
    }
    if !lossy.is_empty() {
        issue(
            RecipeIssueKind::Warning,
            format!("lossy steps: {}", lossy.join(", ")),
        );
    }
    RecipeReport {
        recipe: recipe.name.clone(),
        steps: steps.len(),
        estimated_expansion: expansion,
        lossy_steps: lossy,
        issues,
    }
}

/// Validate a set of recipes including the dependency graph:
/// duplicate names, unknown dependencies and cycles are
/// errors; per-recipe issues are folded in. Returns reports
/// in input order plus a topological run order (dependencies
/// first) when the graph is acyclic and complete.
pub fn validate_recipes(recipes: &[Recipe]) -> Result<(Vec<RecipeReport>, Vec<String>), String> {
    if recipes.len() > MAX_RECIPES {
        return Err(format!(
            "{} recipes; the limit is {MAX_RECIPES}",
            recipes.len()
        ));
    }
    let mut reports: Vec<RecipeReport> = recipes.iter().map(validate_recipe).collect();
    let mut add_issue = |idx: usize, message: String| {
        reports[idx].issues.push(RecipeIssue {
            recipe: recipes[idx].name.clone(),
            kind: RecipeIssueKind::Error,
            message,
        });
    };
    // Name lookup by set/map, not a scan per dependency:
    // depends_on was uncapped, so a forged recipe set
    // made validation quadratic and emitted an issue per
    // duplicate dependency.
    let names: std::collections::HashSet<&str> = recipes.iter().map(|r| r.name.as_str()).collect();
    let mut has_duplicate = false;
    for i in 0..recipes.len() {
        for j in i + 1..recipes.len() {
            if recipes[i].name == recipes[j].name {
                // Every copy is ambiguous, not only the
                // later ones (proof19).
                has_duplicate = true;
                add_issue(i, format!("duplicate recipe name {:?}", recipes[i].name));
                add_issue(j, format!("duplicate recipe name {:?}", recipes[j].name));
            }
        }
        if recipes[i].depends_on.len() > MAX_RECIPES {
            add_issue(
                i,
                format!(
                    "{} dependencies; the limit is {MAX_RECIPES}",
                    recipes[i].depends_on.len()
                ),
            );
            continue;
        }
        let mut seen_deps: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for dep in &recipes[i].depends_on {
            if !seen_deps.insert(dep.as_str()) {
                continue;
            }
            if dep == &recipes[i].name {
                add_issue(i, "recipe depends on itself".into());
            } else if !names.contains(dep.as_str()) {
                add_issue(i, format!("unknown dependency {dep:?}"));
            }
        }
    }
    // Kahn topological sort; leftovers are in (or downstream
    // of) a cycle. Dependency positions resolve through a
    // map, and over-cap dependency lists never resolve.
    let position: std::collections::HashMap<&str, usize> = recipes
        .iter()
        .enumerate()
        .map(|(idx, r)| (r.name.as_str(), idx))
        .collect();
    let mut order: Vec<String> = Vec::new();
    let mut done: Vec<bool> = vec![false; recipes.len()];
    loop {
        let mut progressed = false;
        for i in 0..recipes.len() {
            if done[i] || recipes[i].depends_on.len() > MAX_RECIPES {
                continue;
            }
            let ready = recipes[i]
                .depends_on
                .iter()
                .all(|dep| position.get(dep.as_str()).is_some_and(|pos| done[*pos]));
            if ready {
                done[i] = true;
                order.push(recipes[i].name.clone());
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    if has_duplicate {
        // No trustworthy order over ambiguous names.
        order.clear();
    }
    if order.len() < recipes.len() && !has_duplicate {
        for i in 0..recipes.len() {
            if !done[i] {
                add_issue(i, "dependency cycle (or depends on one)".into());
            }
        }
        order.clear();
    }
    Ok((reports, order))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, looks_sensitive};

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: 1_797_000_000 + id as i64,
            source: crate::model::Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    #[test]
    fn checksum_known_vectors() {
        // CRC-32 of "123456789" is the standard check value.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_ne!(fnv1a64(b"a"), fnv1a64(b"b"));
        let c = Checksum::of("hello 🦀");
        assert!(c.matches("hello 🦀"));
        assert!(!c.matches("hello"));
        assert_eq!(Checksum::parse(&c.token()), Some(c));
        assert_eq!(Checksum::parse("junk"), None);
    }

    #[test]
    fn bundle_round_trip_all_representations() {
        let entries = vec![
            entry(1, "plain note\nwith lines"),
            entry(2, "https://example.com/path"),
            entry(3, "text with ``` fences ``` and <tags> & \"quotes\""),
        ];
        let bundle = pack_bundle(&entries, &Representation::ALL, 1_797_100_000).unwrap();
        assert_eq!(bundle.payload_count(), 9);
        let text = serialize_bundle(&bundle).unwrap();
        let parsed = parse_bundle(&text).unwrap();
        assert_eq!(parsed, bundle);
        let verification = verify_bundle(&parsed);
        assert!(verification.ok, "{verification:?}");
        let candidates = unpack_bundle(&text).unwrap();
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].text, "plain note\nwith lines");
        assert_eq!(candidates[0].representation, Representation::Plain);
        // HTML payload escaped, markdown fence lengthened.
        let html = &parsed.entries[2].payloads[1].text;
        assert!(html.contains("&lt;tags&gt;"), "{html}");
        let md = &parsed.entries[2].payloads[2].text;
        assert!(md.starts_with("````"), "{md}");
    }

    #[test]
    fn bundle_payload_may_look_like_manifest() {
        let entries = vec![entry(1, "end-bundle\nentry 9 text 0 0\npayload plain x 1")];
        let bundle = pack_bundle(&entries, &[Representation::Plain], 0).unwrap();
        let text = serialize_bundle(&bundle).unwrap();
        let candidates = unpack_bundle(&text).unwrap();
        assert_eq!(candidates[0].text, entries[0].text);
    }

    #[test]
    fn pack_refuses_sensitive_duplicate_and_oversized() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut unflagged = entry(1, &secret);
        unflagged.sensitive = false;
        let err = pack_bundle(&[unflagged], &[], 0).unwrap_err();
        assert!(err.contains("sensitive"), "{err}");
        assert!(!err.contains("ghp_"), "error must not echo content");
        let dup = vec![entry(1, "a"), entry(1, "b")];
        assert!(pack_bundle(&dup, &[], 0).is_err());
        let big = vec![entry(1, &"x".repeat(MAX_BUNDLE_PAYLOAD_BYTES + 1))];
        assert!(pack_bundle(&big, &[], 0).is_err());
        let many: Vec<Entry> = (0..=MAX_BUNDLE_ENTRIES as u64)
            .map(|i| entry(i, "x"))
            .collect();
        assert!(pack_bundle(&many, &[], 0).is_err());
    }

    #[test]
    fn verify_catches_corruption_and_sensitive_payload() {
        let entries = vec![entry(1, "ordinary note")];
        let bundle = pack_bundle(&entries, &[Representation::Plain], 0).unwrap();
        let mut text = serialize_bundle(&bundle).unwrap();
        // Flip a payload byte, same length.
        let pos = text.find("ordinary").unwrap();
        text.replace_range(pos..pos + 1, "O");
        let parsed = parse_bundle(&text).unwrap();
        let v = verify_bundle(&parsed);
        assert!(!v.ok);
        assert_eq!(v.corrupted_entry_ids, vec![1]);
        assert!(unpack_bundle(&text).is_err());

        // Hand-built bundle carrying a secret payload with a
        // *correct* checksum: still refused whole.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let evil = Bundle {
            created_unix: 0,
            entries: vec![BundleEntry {
                id: 9,
                kind: EntryKind::Text,
                created_unix: 0,
                pinned: false,
                payloads: vec![BundlePayload {
                    representation: Representation::Plain,
                    checksum: Checksum::of(&secret),
                    text: secret,
                }],
            }],
        };
        // Serialising the hand-built evil bundle refuses;
        // verify/unpack still catch the same payload when
        // it arrives as text from elsewhere.
        assert!(serialize_bundle(&evil).is_err());
        let secret_text = &evil.entries[0].payloads[0].text;
        let text = format!(
            "{BUNDLE_HEADER}\ncreated 0\nentries 1\nentry 9 text 0 0\npayload plain {} {}\n{}\nend-entry\nend-bundle\n",
            evil.entries[0].payloads[0].checksum.token(),
            secret_text.len(),
            secret_text
        );
        let v = verify_bundle(&parse_bundle(&text).unwrap());
        assert_eq!(v.sensitive_entry_ids, vec![9]);
        assert!(!v.ok);
        let err = unpack_bundle(&text).unwrap_err();
        assert!(!err.contains("ghp_"));
    }

    #[test]
    fn parse_rejects_hostile_bundles() {
        for text in [
            "",
            "not a bundle\n",
            "crabby-clipboard-bundle 1\ncreated x\nentries 0\nend-bundle\n",
            "crabby-clipboard-bundle 1\ncreated 0\nentries 999999\nend-bundle\n",
            "crabby-clipboard-bundle 1\ncreated 0\nentries 1\nend-bundle\n",
            "crabby-clipboard-bundle 1\ncreated 0\nentries 0\nend-bundle\nextra\n",
            // Declared payload longer than the input.
            "crabby-clipboard-bundle 1\ncreated 0\nentries 1\nentry 1 text 0 0\npayload plain 0000000000000000.00000000.100 100\nshort\nend-entry\nend-bundle\n",
            // Payload length disagrees with checksum bytes.
            "crabby-clipboard-bundle 1\ncreated 0\nentries 1\nentry 1 text 0 0\npayload plain 0000000000000000.00000000.3 4\nabcd\nend-entry\nend-bundle\n",
        ] {
            assert!(parse_bundle(text).is_err(), "{text:?}");
        }
        assert!(parse_bundle(&"x".repeat(MAX_BUNDLE_BYTES + 1)).is_err());
    }

    #[test]
    fn diff_bundles_by_id_and_checksum() {
        let a = pack_bundle(&[entry(1, "one"), entry(2, "two")], &[], 0).unwrap();
        let b = pack_bundle(&[entry(2, "two"), entry(3, "three")], &[], 0).unwrap();
        let d = diff_bundles(&a, &b);
        assert_eq!(d.added_ids, vec![3]);
        assert_eq!(d.removed_ids, vec![1]);
        assert_eq!(d.unchanged_ids, vec![2]);
        let c = pack_bundle(&[entry(2, "TWO")], &[], 0).unwrap();
        assert_eq!(diff_bundles(&a, &c).changed_ids, vec![2]);
    }

    fn side(id: u64, checksum: u64) -> SyncSide {
        SyncSide {
            id,
            checksum,
            updated_unix: 0,
            pinned: false,
            sensitive: false,
        }
    }

    #[test]
    fn sync_three_way_rules() {
        let base = vec![
            side(1, 10),
            side(2, 20),
            side(3, 30),
            side(4, 40),
            side(5, 50),
        ];
        let local = vec![side(1, 11), side(2, 20), side(4, 44), side(6, 60)];
        let remote = vec![
            side(1, 10),
            side(2, 22),
            side(3, 30),
            side(4, 45),
            side(5, 55),
        ];
        let plan = resolve_sync(&base, &local, &remote).unwrap();
        let by_id = |id: u64| {
            plan.decisions
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .resolution
        };
        assert_eq!(by_id(1), SyncResolution::TakeLocal);
        assert_eq!(by_id(2), SyncResolution::TakeRemote);
        assert_eq!(by_id(3), SyncResolution::DeleteRemote); // absent locally, unchanged remotely
        assert_eq!(by_id(4), SyncResolution::Conflict);
        assert_eq!(by_id(5), SyncResolution::Conflict); // deleted local, edited remote
        assert_eq!(by_id(6), SyncResolution::AddLocal);
        assert_eq!(plan.conflicts, 2);
    }

    #[test]
    fn sync_refuses_sensitive_and_duplicates() {
        let mut secret_side = side(1, 10);
        secret_side.sensitive = true;
        let plan = resolve_sync(&[], &[secret_side], &[]).unwrap();
        assert_eq!(plan.refused_sensitive, 1);
        assert!(plan.decisions.is_empty());
        assert!(resolve_sync(&[], &[side(1, 1), side(1, 2)], &[]).is_err());
    }

    #[test]
    fn recipe_validation_warnings_and_errors() {
        let good = Recipe::new("tidy", "trim | sort-lines | dedupe-lines");
        let report = validate_recipe(&good);
        assert!(report.ok(), "{:?}", report.issues);
        assert_eq!(report.steps, 3);
        assert!(report.lossy_steps.contains(&"dedupe-lines"));

        let silly = Recipe::new("silly", "uppercase | lowercase | trim | trim");
        let report = validate_recipe(&silly);
        assert!(report.ok()); // warnings, not errors
        assert!(report.issues.len() >= 2);

        let bad = Recipe::new("bad", "trim | frobnicate");
        assert!(!validate_recipe(&bad).ok());

        let mut expanding = Recipe::new("expand", "hex-encode | hex-encode | hex-encode");
        expanding.max_expansion = 4.0;
        let report = validate_recipe(&expanding);
        assert_eq!(report.estimated_expansion, 8.0);
        assert!(report
            .issues
            .iter()
            .any(|i| i.message.contains("expansion")));
    }

    #[test]
    fn recipe_graph_order_cycles_and_unknown() {
        let mut a = Recipe::new("a", "trim");
        a.depends_on = vec!["b".into()];
        let b = Recipe::new("b", "lowercase");
        let (reports, order) = validate_recipes(&[a, b]).unwrap();
        assert!(reports.iter().all(|r| r.ok()));
        assert_eq!(order, vec!["b".to_string(), "a".to_string()]);

        let mut x = Recipe::new("x", "trim");
        x.depends_on = vec!["y".into()];
        let mut y = Recipe::new("y", "trim");
        y.depends_on = vec!["x".into()];
        let (reports, order) = validate_recipes(&[x, y]).unwrap();
        assert!(order.is_empty());
        assert!(reports.iter().all(|r| !r.ok()));

        let mut z = Recipe::new("z", "trim");
        z.depends_on = vec!["missing".into()];
        let (reports, _) = validate_recipes(&[z]).unwrap();
        assert!(!reports[0].ok());
    }
}
