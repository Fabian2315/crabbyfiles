//! Binary startup-entry formats: macOS binary property lists
//! (`bplist00`, the form `plutil -convert binary1` and many
//! installers write LaunchAgents in) and Windows Shell Links
//! (`.lnk`, MS-SHLLINK, the form Explorer puts in the Startup
//! folder).
//!
//! Both parsers are display-only: nothing here executes,
//! expands environment variables, or follows a target. They
//! are hostile-bounded in the same spirit as the XML plist
//! parser in [`crate::startup`]: input size, element/string
//! budgets and nesting depth are capped, every offset is
//! checked against the structure that owns it, duplicate
//! dict keys / extra-data blocks and ANSI-vs-Unicode
//! disagreements are refused by name instead of guessed at,
//! and a malformed file is an error the caller can label —
//! never a partially invented entry.
//!
//! The bplist writer exists for exactly one job: flipping a
//! user LaunchAgent's `Disabled` key while keeping the file
//! binary and preserving every modelled value (strings,
//! bools, integers, reals, dates, data blobs, UIDs, nested
//! arrays/dicts). It refuses values it cannot encode
//! (`PlistValue::Other`, non-finite reals) rather than
//! dropping them, and the toggle path verifies the rewritten
//! bytes parse back to the same label with the new
//! `Disabled` value before anything is written to disk.

use crate::startup::PlistValue;

/// Largest binary plist / shortcut this module will parse.
/// The scan reads are capped tighter for plists
/// (`MAX_PLIST_BYTES`); this is the parser's own backstop so
/// a direct caller cannot hand it an unbounded slice.
pub const MAX_BINARY_STARTUP_BYTES: usize = 4 * 1024 * 1024;
/// Materialised plist elements (dict keys count too). Shared
/// object references are charged per materialisation, so a
/// small file that references one sub-array thousands of
/// times cannot expand without bound.
const MAX_PLIST_ELEMENTS: usize = 10_000;
/// Materialised string/data payload bytes across one plist.
const MAX_PLIST_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Nesting depth, matching the XML plist parser.
const MAX_PLIST_DEPTH: usize = 32;
/// Longest `.lnk` field, in characters. Windows long paths
/// run to ~32k; anything past that is not a real shortcut.
const MAX_LNK_FIELD_CHARS: usize = 32_768;

// ---------- binary plist (bplist00) ----------

struct BplistReader<'a> {
    data: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    /// Objects live in `data[8..objects_end]`; the offset
    /// table and trailer after that are never payload.
    objects_end: usize,
    elements_left: usize,
    payload_left: usize,
}

fn be_uint(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

impl BplistReader<'_> {
    fn charge_element(&mut self) -> Option<()> {
        self.elements_left = self.elements_left.checked_sub(1)?;
        Some(())
    }

    fn charge_payload(&mut self, bytes: usize) -> Option<()> {
        self.payload_left = self.payload_left.checked_sub(bytes)?;
        Some(())
    }

    /// Payload slice of one object: must stay inside the
    /// object region, never reaching into the offset table.
    fn payload(&self, start: usize, len: usize) -> Option<&[u8]> {
        let end = start.checked_add(len)?;
        if end > self.objects_end {
            return None;
        }
        self.data.get(start..end)
    }

    fn read_ref(&self, at: usize) -> Option<usize> {
        let bytes = self.payload(at, self.ref_size)?;
        let index = be_uint(bytes) as usize;
        (index < self.offsets.len()).then_some(index)
    }

    fn read(&mut self, index: usize, depth: usize) -> Option<PlistValue> {
        if depth > MAX_PLIST_DEPTH {
            return None;
        }
        self.charge_element()?;
        let at = *self.offsets.get(index)?;
        let marker = *self.data.get(at)?;
        let kind = marker >> 4;
        let mut info = usize::from(marker & 0x0F);
        let mut pos = at + 1;
        if info == 0x0F && kind != 0x0 {
            // Extended length: an inline int object follows.
            // Canonical writers only use it for lengths that do
            // not fit the marker nibble.
            let len_marker = *self.data.get(pos)?;
            if len_marker >> 4 != 0x1 || len_marker & 0x0F > 3 {
                return None;
            }
            let nbytes = 1usize << (len_marker & 0x0F);
            let bytes = self.payload(pos + 1, nbytes)?;
            let len = be_uint(bytes);
            if len < 15 || len > MAX_BINARY_STARTUP_BYTES as u64 {
                return None;
            }
            info = len as usize;
            pos += 1 + nbytes;
        }
        match kind {
            0x0 => match info {
                0x0 => Some(PlistValue::Null),
                0x8 => Some(PlistValue::Bool(false)),
                0x9 => Some(PlistValue::Bool(true)),
                // 0xF is fill/padding, not a value.
                _ => None,
            },
            0x1 => {
                // Signed integer, 1/2/4/8 bytes; 16-byte ints
                // only when they are a sign-extended i64.
                if info > 4 {
                    return None;
                }
                let nbytes = 1usize << info;
                let bytes = self.payload(pos, nbytes)?;
                if nbytes == 16 {
                    let (head, tail) = bytes.split_at(8);
                    let value = i64::from_be_bytes(tail.try_into().ok()?);
                    let fill = if value < 0 { 0xFF } else { 0x00 };
                    if head.iter().any(|b| *b != fill) {
                        return None;
                    }
                    Some(PlistValue::Integer(value))
                } else {
                    let mut buf = [if bytes[0] & 0x80 != 0 { 0xFF } else { 0 }; 8];
                    buf[8 - nbytes..].copy_from_slice(bytes);
                    Some(PlistValue::Integer(i64::from_be_bytes(buf)))
                }
            }
            0x2 => {
                let nbytes = 1usize.checked_shl(info as u32)?;
                let bytes = self.payload(pos, nbytes)?;
                let value = match nbytes {
                    4 => f64::from(f32::from_be_bytes(bytes.try_into().ok()?)),
                    8 => f64::from_be_bytes(bytes.try_into().ok()?),
                    _ => return None,
                };
                value.is_finite().then_some(PlistValue::Real(value))
            }
            0x3 => {
                if info != 3 {
                    return None;
                }
                let bytes = self.payload(pos, 8)?;
                let value = f64::from_be_bytes(bytes.try_into().ok()?);
                value.is_finite().then_some(PlistValue::Date(value))
            }
            0x4 => {
                self.charge_payload(info)?;
                Some(PlistValue::Data(self.payload(pos, info)?.to_vec()))
            }
            0x5 => {
                self.charge_payload(info)?;
                let bytes = self.payload(pos, info)?;
                // The ASCII string type means ASCII; a high
                // byte here is a writer/parser disagreement
                // about the encoding, not text to lossy-decode.
                if bytes.iter().any(|b| *b >= 0x80) {
                    return None;
                }
                Some(PlistValue::String(
                    std::str::from_utf8(bytes).ok()?.to_string(),
                ))
            }
            0x6 => {
                self.charge_payload(info.checked_mul(2)?)?;
                let bytes = self.payload(pos, info.checked_mul(2)?)?;
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                // Strict: unpaired surrogates refuse the file
                // instead of becoming replacement characters in
                // a label or program path.
                Some(PlistValue::String(String::from_utf16(&units).ok()?))
            }
            0x8 => {
                let nbytes = info + 1;
                if nbytes > 8 {
                    return None;
                }
                let bytes = self.payload(pos, nbytes)?;
                Some(PlistValue::Uid(be_uint(bytes)))
            }
            0xA | 0xC => {
                // Array, and set (read as an array: launchd has
                // no set values, and order is preserved).
                if info > self.elements_left {
                    return None;
                }
                let refs_end = pos.checked_add(info.checked_mul(self.ref_size)?)?;
                if refs_end > self.objects_end {
                    return None;
                }
                let mut items = Vec::with_capacity(info);
                for i in 0..info {
                    let r = self.read_ref(pos + i * self.ref_size)?;
                    items.push(self.read(r, depth + 1)?);
                }
                Some(PlistValue::Array(items))
            }
            0xD => {
                if info > self.elements_left / 2 {
                    return None;
                }
                let refs_end = pos.checked_add(info.checked_mul(2 * self.ref_size)?)?;
                if refs_end > self.objects_end {
                    return None;
                }
                let mut pairs: Vec<(String, PlistValue)> = Vec::with_capacity(info);
                let mut seen_keys = std::collections::HashSet::with_capacity(info);
                for i in 0..info {
                    let key_ref = self.read_ref(pos + i * self.ref_size)?;
                    let value_ref = self.read_ref(pos + (info + i) * self.ref_size)?;
                    let key = match self.read(key_ref, depth + 1)? {
                        PlistValue::String(s) => s,
                        _ => return None,
                    };
                    // Duplicate keys: two readers could pick
                    // different values (e.g. two `Disabled`
                    // keys), so the file is refused whole.
                    if !seen_keys.insert(key.clone()) {
                        return None;
                    }
                    let value = self.read(value_ref, depth + 1)?;
                    pairs.push((key, value));
                }
                Some(PlistValue::Dict(pairs))
            }
            _ => None,
        }
    }
}

/// Parse a binary plist whose root is a dict (every
/// LaunchAgent). `None` on anything malformed, over budget,
/// a non-dict root, or a trailer/offset table that does not
/// describe this exact byte string.
pub fn parse_binary_plist_dict(bytes: &[u8]) -> Option<Vec<(String, PlistValue)>> {
    if bytes.len() < 8 + 32 || bytes.len() > MAX_BINARY_STARTUP_BYTES {
        return None;
    }
    if !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &bytes[bytes.len() - 32..];
    // Six unused bytes, then offset/ref sizes. Writers zero
    // the unused bytes; a nonzero one means this is not the
    // format the rest of the trailer claims.
    if trailer[..6].iter().any(|b| *b != 0) {
        return None;
    }
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return None;
    }
    let num_objects = be_uint(&trailer[8..16]);
    let top_object = be_uint(&trailer[16..24]);
    let offset_table_at = be_uint(&trailer[24..32]);
    if num_objects == 0 || num_objects > MAX_PLIST_ELEMENTS as u64 {
        return None;
    }
    // References must be able to name every object.
    if ref_size < 8 && num_objects > (1u64 << (8 * ref_size)) {
        return None;
    }
    if top_object >= num_objects {
        return None;
    }
    let offset_table_at = usize::try_from(offset_table_at).ok()?;
    let num_objects = num_objects as usize;
    let table_end = offset_table_at.checked_add(num_objects.checked_mul(offset_size)?)?;
    // The offset table sits after the objects and before the
    // trailer; it may not overlap either.
    if offset_table_at < 8 || table_end > bytes.len() - 32 {
        return None;
    }
    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let at = offset_table_at + i * offset_size;
        let offset = be_uint(&bytes[at..at + offset_size]) as usize;
        if offset < 8 || offset >= offset_table_at {
            return None;
        }
        offsets.push(offset);
    }
    let mut reader = BplistReader {
        data: bytes,
        offsets,
        ref_size,
        objects_end: offset_table_at,
        elements_left: MAX_PLIST_ELEMENTS,
        payload_left: MAX_PLIST_PAYLOAD_BYTES,
    };
    match reader.read(top_object as usize, 0)? {
        PlistValue::Dict(pairs) => Some(pairs),
        _ => None,
    }
}

/// Flatten a value tree into an object list (root first),
/// charging the same budgets the reader enforces so anything
/// written here reads back.
fn flatten_plist(
    value: &PlistValue,
    depth: usize,
    objects: &mut Vec<PlistValue>,
    payload_left: &mut usize,
) -> Option<usize> {
    if depth > MAX_PLIST_DEPTH || objects.len() >= MAX_PLIST_ELEMENTS {
        return None;
    }
    let index = objects.len();
    objects.push(PlistValue::Null); // placeholder, filled below
    let filled = match value {
        PlistValue::Array(items) => {
            let mut refs = Vec::with_capacity(items.len());
            for item in items {
                refs.push(PlistValue::Uid(
                    flatten_plist(item, depth + 1, objects, payload_left)? as u64,
                ));
            }
            PlistValue::Array(refs)
        }
        PlistValue::Dict(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            let mut seen_keys = std::collections::HashSet::with_capacity(pairs.len());
            for (key, val) in pairs {
                if !seen_keys.insert(key) {
                    return None;
                }
                *payload_left = payload_left.checked_sub(key.len())?;
                let key_index = flatten_plist(
                    &PlistValue::String(key.clone()),
                    depth + 1,
                    objects,
                    payload_left,
                )?;
                let value_index = flatten_plist(val, depth + 1, objects, payload_left)?;
                // Key index smuggled as a decimal string; the
                // emitter decodes it. Dict order is preserved.
                out.push((
                    format!("{key_index:020}"),
                    PlistValue::Uid(value_index as u64),
                ));
            }
            PlistValue::Dict(out)
        }
        PlistValue::String(s) => {
            *payload_left = payload_left.checked_sub(s.len())?;
            value.clone()
        }
        PlistValue::Data(d) => {
            *payload_left = payload_left.checked_sub(d.len())?;
            value.clone()
        }
        PlistValue::Real(r) | PlistValue::Date(r) if !r.is_finite() => return None,
        PlistValue::Other(_) => return None,
        other => other.clone(),
    };
    objects[index] = filled;
    Some(index)
}

fn emit_marker(out: &mut Vec<u8>, kind: u8, len: usize) {
    if len < 15 {
        out.push((kind << 4) | len as u8);
    } else {
        out.push((kind << 4) | 0x0F);
        // Extended length as the smallest unsigned int object.
        let (width, shift) = if len <= u8::MAX as usize {
            (1usize, 0u8)
        } else if len <= u16::MAX as usize {
            (2, 1)
        } else if len <= u32::MAX as usize {
            (4, 2)
        } else {
            (8, 3)
        };
        out.push(0x10 | shift);
        out.extend_from_slice(&(len as u64).to_be_bytes()[8 - width..]);
    }
}

fn emit_plist_object(value: &PlistValue, ref_size: usize, out: &mut Vec<u8>) {
    match value {
        PlistValue::Null => out.push(0x00),
        PlistValue::Bool(false) => out.push(0x08),
        PlistValue::Bool(true) => out.push(0x09),
        PlistValue::Integer(n) => {
            let (width, shift) = if i8::try_from(*n).is_ok() {
                (1usize, 0u8)
            } else if i16::try_from(*n).is_ok() {
                (2, 1)
            } else if i32::try_from(*n).is_ok() {
                (4, 2)
            } else {
                (8, 3)
            };
            out.push(0x10 | shift);
            out.extend_from_slice(&n.to_be_bytes()[8 - width..]);
        }
        PlistValue::Real(r) => {
            out.push(0x23);
            out.extend_from_slice(&r.to_be_bytes());
        }
        PlistValue::Date(r) => {
            out.push(0x33);
            out.extend_from_slice(&r.to_be_bytes());
        }
        PlistValue::Data(d) => {
            emit_marker(out, 0x4, d.len());
            out.extend_from_slice(d);
        }
        PlistValue::String(s) if s.is_ascii() => {
            emit_marker(out, 0x5, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        PlistValue::String(s) => {
            let units: Vec<u16> = s.encode_utf16().collect();
            emit_marker(out, 0x6, units.len());
            for unit in units {
                out.extend_from_slice(&unit.to_be_bytes());
            }
        }
        PlistValue::Uid(u) => {
            let width = if *u <= u8::MAX as u64 {
                1usize
            } else if *u <= u16::MAX as u64 {
                2
            } else if *u <= u32::MAX as u64 {
                4
            } else {
                8
            };
            out.push(0x80 | (width - 1) as u8);
            out.extend_from_slice(&u.to_be_bytes()[8 - width..]);
        }
        PlistValue::Array(refs) => {
            emit_marker(out, 0xA, refs.len());
            for r in refs {
                if let PlistValue::Uid(index) = r {
                    out.extend_from_slice(&index.to_be_bytes()[8 - ref_size..]);
                }
            }
        }
        PlistValue::Dict(pairs) => {
            emit_marker(out, 0xD, pairs.len());
            for (key_index, _) in pairs {
                let index: u64 = key_index.parse().unwrap_or(0);
                out.extend_from_slice(&index.to_be_bytes()[8 - ref_size..]);
            }
            for (_, value) in pairs {
                if let PlistValue::Uid(index) = value {
                    out.extend_from_slice(&index.to_be_bytes()[8 - ref_size..]);
                }
            }
        }
        // flatten_plist refuses Other before emission.
        PlistValue::Other(_) => {}
    }
}

/// Serialise a dict as a binary plist. `None` when a value
/// cannot be encoded without loss (see module docs) or the
/// tree is over the reader's budgets.
pub fn write_binary_plist_dict(pairs: &[(String, PlistValue)]) -> Option<Vec<u8>> {
    let mut objects = Vec::new();
    let mut payload_left = MAX_PLIST_PAYLOAD_BYTES;
    flatten_plist(
        &PlistValue::Dict(pairs.to_vec()),
        0,
        &mut objects,
        &mut payload_left,
    )?;
    let ref_size = if objects.len() < 256 { 1 } else { 2 };
    let mut body = b"bplist00".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for object in &objects {
        offsets.push(body.len());
        emit_plist_object(object, ref_size, &mut body);
    }
    let offset_table_at = body.len();
    let offset_size = if offset_table_at < 256 {
        1usize
    } else if offset_table_at < 65_536 {
        2
    } else if offset_table_at < 1 << 24 {
        3
    } else {
        4
    };
    for offset in &offsets {
        body.extend_from_slice(&offset.to_be_bytes()[8 - offset_size..]);
    }
    // Trailer: 6 unused, sizes, counts, offset-table position.
    body.extend_from_slice(&[0u8; 6]);
    body.push(offset_size as u8);
    body.push(ref_size as u8);
    body.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes()); // top object
    body.extend_from_slice(&(offset_table_at as u64).to_be_bytes());
    if body.len() > MAX_BINARY_STARTUP_BYTES {
        return None;
    }
    // The writer's contract: what it emits, the reader reads
    // back identically.
    match parse_binary_plist_dict(&body) {
        Some(round_trip) if round_trip == pairs => Some(body),
        _ => None,
    }
}

/// Set the top-level `Disabled` key of a binary LaunchAgent
/// plist, preserving every other modelled value and the
/// binary format. Refuses a non-binary or unparseable file,
/// a missing/empty `Label`, and a non-boolean `Disabled`.
pub fn set_binary_plist_disabled(bytes: &[u8], disabled: bool) -> Result<Vec<u8>, String> {
    let mut pairs = parse_binary_plist_dict(bytes)
        .ok_or_else(|| "not a parseable binary plist; refusing to edit it".to_string())?;
    let label = pairs
        .iter()
        .find(|(k, _)| k == "Label")
        .and_then(|(_, v)| v.as_str())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "binary plist has no Label; refusing to edit it".to_string())?
        .to_string();
    match pairs.iter_mut().find(|(k, _)| k == "Disabled") {
        Some((_, value)) => {
            if value.as_bool().is_none() {
                return Err("the Disabled key does not hold a boolean; refusing to edit it".into());
            }
            *value = PlistValue::Bool(disabled);
        }
        None => pairs.push(("Disabled".into(), PlistValue::Bool(disabled))),
    }
    let out = write_binary_plist_dict(&pairs).ok_or_else(|| {
        "binary plist holds values that cannot be rewritten without loss; refusing to edit it"
            .to_string()
    })?;
    // Verify before reporting success: same label, new value.
    let check = parse_binary_plist_dict(&out)
        .ok_or_else(|| "rewritten binary plist does not parse; refusing to edit it".to_string())?;
    let ok = check
        .iter()
        .find(|(k, _)| k == "Label")
        .and_then(|(_, v)| v.as_str())
        .map(str::trim)
        == Some(label.as_str())
        && check
            .iter()
            .find(|(k, _)| k == "Disabled")
            .and_then(|(_, v)| v.as_bool())
            == Some(disabled);
    if ok {
        Ok(out)
    } else {
        Err("could not rewrite the Disabled key unambiguously; refusing to edit it".into())
    }
}

// ---------- Windows Shell Link (.lnk, MS-SHLLINK) ----------

const LNK_HEADER_SIZE: usize = 76;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const FLAG_HAS_ID_LIST: u32 = 0x0000_0001;
const FLAG_HAS_LINK_INFO: u32 = 0x0000_0002;
const FLAG_HAS_NAME: u32 = 0x0000_0004;
const FLAG_HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const FLAG_HAS_WORKING_DIR: u32 = 0x0000_0010;
const FLAG_HAS_ARGUMENTS: u32 = 0x0000_0020;
const FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0040;
const FLAG_IS_UNICODE: u32 = 0x0000_0080;
const FLAG_FORCE_NO_LINK_INFO: u32 = 0x0000_0100;
const FLAG_HAS_EXP_STRING: u32 = 0x0000_0200;
const FLAG_HAS_EXP_ICON: u32 = 0x0000_4000;
const FLAG_PREFER_ENVIRONMENT_PATH: u32 = 0x0200_0000;

/// One parsed `.lnk` shortcut, display fields only. The
/// target is as written (environment variables verbatim,
/// never expanded); `target_is_relative` /
/// `target_from_environment` say which representation won.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedWindowsShortcut {
    pub target: String,
    pub target_is_relative: bool,
    pub target_from_environment: bool,
    /// Header `FILE_ATTRIBUTE_DIRECTORY` hint.
    pub target_is_directory: bool,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
    pub comment: Option<String>,
    pub icon_location: Option<String>,
    pub icon_index: i32,
    pub relative_path: Option<String>,
    /// Mapped-drive name from a network link (`Z:`), when the
    /// target is a UNC path behind a drive mapping.
    pub device_name: Option<String>,
    pub show_command: u32,
    pub hot_key: u16,
}

fn lnk_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn lnk_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// ANSI field text: the writer's codepage is not recorded in
/// the file, so bytes map through Latin-1 exactly (nothing
/// dropped or invented); a Unicode spelling, when present,
/// is authoritative for non-ASCII text.
fn ansi_text(raw: &[u8]) -> String {
    raw.iter().map(|b| char::from(*b)).collect()
}

fn check_lnk_text(text: &str) -> Result<(), String> {
    if text.chars().count() > MAX_LNK_FIELD_CHARS {
        return Err("shortcut field is too long".into());
    }
    if text.contains('\0') || text.chars().any(|c| c.is_control() && c != '\t') {
        return Err("shortcut field contains control characters".into());
    }
    Ok(())
}

fn lnk_ansi_z(region: &[u8], off: usize) -> Result<String, String> {
    let rest = region
        .get(off..)
        .ok_or_else(|| "shortcut string offset out of bounds".to_string())?;
    let end = rest
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| "unterminated shortcut string".to_string())?;
    let text = ansi_text(&rest[..end]);
    check_lnk_text(&text)?;
    Ok(text)
}

fn lnk_utf16_z(region: &[u8], off: usize) -> Result<String, String> {
    let rest = region
        .get(off..)
        .ok_or_else(|| "shortcut string offset out of bounds".to_string())?;
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        let unit = lnk_u16(rest, i).ok_or_else(|| "unterminated shortcut string".to_string())?;
        if unit == 0 {
            break;
        }
        units.push(unit);
        i += 2;
        if units.len() > MAX_LNK_FIELD_CHARS {
            return Err("shortcut field is too long".into());
        }
    }
    let text = String::from_utf16(&units)
        .map_err(|_| "shortcut string is not valid UTF-16".to_string())?;
    check_lnk_text(&text)?;
    Ok(text)
}

/// Pick between the ANSI and Unicode spellings of one field.
/// Both present, non-empty, plain-ASCII and different is
/// ambiguous (readers pick different ones) and refused; a
/// non-ASCII ANSI spelling beside Unicode is the normal
/// lossy codepage copy, and Unicode wins. An empty spelling
/// beside a value is the placeholder some writers emit.
fn pick_spelling(ansi: Option<String>, unicode: Option<String>) -> Result<Option<String>, String> {
    match (ansi, unicode) {
        (Some(a), Some(u))
            if !a.is_empty()
                && !u.is_empty()
                && a != u
                && a.bytes().all(|b| (0x20..0x7F).contains(&b)) =>
        {
            Err("ANSI and Unicode shortcut strings disagree".into())
        }
        (Some(a), Some(u)) => Ok(Some(if u.is_empty() { a } else { u })),
        (Some(a), None) => Ok(Some(a)),
        (None, Some(u)) => Ok(Some(u)),
        (None, None) => Ok(None),
    }
}

fn join_windows_path(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        base.to_string()
    } else if base.ends_with(['\\', '/']) {
        format!("{base}{}", suffix.trim_start_matches(['\\', '/']))
    } else {
        format!("{base}\\{suffix}")
    }
}

/// Fixed-size extra-data blocks (signature -> exact size).
/// Variable blocks (shim, property store, ID-list variants,
/// unknown future blocks) are skipped by size after the
/// generic bounds/duplicate checks.
fn fixed_extra_block_size(signature: u32) -> Option<usize> {
    Some(match signature {
        0xA000_0001 => 0x314, // EnvironmentVariableDataBlock
        0xA000_0002 => 0x0CC, // ConsoleDataBlock
        0xA000_0003 => 0x060, // TrackerDataBlock
        0xA000_0004 => 0x00C, // ConsoleFEDataBlock
        0xA000_0005 => 0x010, // SpecialFolderDataBlock
        0xA000_0006 => 0x314, // DarwinDataBlock
        0xA000_0007 => 0x314, // IconEnvironmentDataBlock
        0xA000_000B => 0x01C, // KnownFolderDataBlock
        _ => return None,
    })
}

/// Target/icon text from an environment data block: 260 ANSI
/// bytes then 260 UTF-16 units, each NUL-terminated with
/// zero padding (hidden bytes after the terminator refuse).
fn env_block_text(block: &[u8]) -> Result<Option<String>, String> {
    let ansi_raw = block
        .get(8..8 + 260)
        .ok_or_else(|| "truncated environment block".to_string())?;
    let ansi_end = ansi_raw
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| "unterminated environment block string".to_string())?;
    if ansi_raw[ansi_end..].iter().any(|b| *b != 0) {
        return Err("environment block has hidden bytes after its terminator".into());
    }
    let ansi = ansi_text(&ansi_raw[..ansi_end]);
    check_lnk_text(&ansi)?;
    let uni_raw = block
        .get(8 + 260..8 + 260 + 520)
        .ok_or_else(|| "truncated environment block".to_string())?;
    let mut units = Vec::new();
    let mut terminated_at = None;
    for (i, pair) in uni_raw.chunks_exact(2).enumerate() {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            terminated_at = Some(i);
            break;
        }
        units.push(unit);
    }
    let terminated_at =
        terminated_at.ok_or_else(|| "unterminated environment block string".to_string())?;
    if uni_raw[(terminated_at + 1) * 2..].iter().any(|b| *b != 0) {
        return Err("environment block has hidden bytes after its terminator".into());
    }
    let unicode = String::from_utf16(&units)
        .map_err(|_| "environment block is not valid UTF-16".to_string())?;
    check_lnk_text(&unicode)?;
    pick_spelling(
        (!ansi.is_empty()).then_some(ansi),
        (!unicode.is_empty()).then_some(unicode),
    )
}

/// Parse a `.lnk` Shell Link. Every structure is
/// bounds-checked against its owner; malformed input is a
/// named refusal, never a partial guess. Target precedence:
/// environment block when the header says to prefer it, then
/// LinkInfo (local base or network name, plus common path
/// suffix), then the environment block, then the relative
/// path. A shortcut with no target anywhere is refused.
pub fn parse_windows_shortcut(bytes: &[u8]) -> Result<ParsedWindowsShortcut, String> {
    if bytes.len() < LNK_HEADER_SIZE || bytes.len() > MAX_BINARY_STARTUP_BYTES {
        return Err("shortcut size out of range".into());
    }
    if lnk_u32(bytes, 0) != Some(LNK_HEADER_SIZE as u32) || bytes.get(4..20) != Some(&LNK_CLSID[..])
    {
        return Err("bad shortcut header or CLSID".into());
    }
    let flags = lnk_u32(bytes, 20).ok_or("truncated shortcut header")?;
    if flags & FLAG_FORCE_NO_LINK_INFO != 0 && flags & FLAG_HAS_LINK_INFO != 0 {
        return Err("shortcut both forces and carries LinkInfo".into());
    }
    // Reserved header fields are zero in every real writer.
    if lnk_u16(bytes, 66) != Some(0)
        || lnk_u32(bytes, 68) != Some(0)
        || lnk_u32(bytes, 72) != Some(0)
    {
        return Err("shortcut header reserved fields are not zero".into());
    }
    let unicode = flags & FLAG_IS_UNICODE != 0;
    let mut out = ParsedWindowsShortcut {
        target_is_directory: lnk_u32(bytes, 24).unwrap_or(0) & 0x10 != 0,
        icon_index: lnk_u32(bytes, 56).unwrap_or(0) as i32,
        show_command: lnk_u32(bytes, 60).unwrap_or(0),
        hot_key: lnk_u16(bytes, 64).unwrap_or(0),
        ..ParsedWindowsShortcut::default()
    };
    let mut pos = LNK_HEADER_SIZE;

    if flags & FLAG_HAS_ID_LIST != 0 {
        let size = usize::from(lnk_u16(bytes, pos).ok_or("truncated IDList")?);
        let start = pos + 2;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or("IDList overruns the file")?;
        // Items are size-prefixed and the list ends with a
        // two-byte zero terminal as its last item.
        let mut item = start;
        loop {
            if item + 2 > end {
                return Err("IDList has no terminal item".into());
            }
            let item_size = usize::from(lnk_u16(bytes, item).ok_or("truncated IDList item")?);
            if item_size == 0 {
                if item + 2 != end {
                    return Err("IDList terminal item is not last".into());
                }
                break;
            }
            if item_size < 3 || item + item_size > end {
                return Err("IDList item size out of range".into());
            }
            item += item_size;
        }
        pos = end;
    }

    let mut link_info_target: Option<String> = None;
    if flags & FLAG_HAS_LINK_INFO != 0 {
        let size = lnk_u32(bytes, pos).ok_or("truncated LinkInfo")? as usize;
        let header = lnk_u32(bytes, pos + 4).ok_or("truncated LinkInfo")? as usize;
        if size < 0x1C || header < 0x1C || header > size || pos + size > bytes.len() {
            return Err("LinkInfo size out of range".into());
        }
        let region = &bytes[pos..pos + size];
        let link_flags = lnk_u32(region, 8).ok_or("truncated LinkInfo")?;
        if link_flags & !0b11 != 0 {
            return Err("LinkInfo flags out of range".into());
        }
        let volume_off = lnk_u32(region, 12).unwrap_or(0) as usize;
        let local_off = lnk_u32(region, 16).unwrap_or(0) as usize;
        let network_off = lnk_u32(region, 20).unwrap_or(0) as usize;
        let suffix_off = lnk_u32(region, 24).unwrap_or(0) as usize;
        let (local_u_off, suffix_u_off) = if header >= 0x24 {
            (
                lnk_u32(region, 28).unwrap_or(0) as usize,
                lnk_u32(region, 32).unwrap_or(0) as usize,
            )
        } else {
            (0, 0)
        };
        let field = |ansi_off: usize, uni_off: usize| -> Result<Option<String>, String> {
            if (ansi_off != 0 && ansi_off < header) || (uni_off != 0 && uni_off < header) {
                return Err("LinkInfo string offset inside its header".into());
            }
            pick_spelling(
                (ansi_off != 0)
                    .then(|| lnk_ansi_z(region, ansi_off))
                    .transpose()?,
                (uni_off != 0)
                    .then(|| lnk_utf16_z(region, uni_off))
                    .transpose()?,
            )
        };
        let suffix = field(suffix_off, suffix_u_off)?.unwrap_or_default();
        if link_flags & 0b01 != 0 {
            // VolumeIDAndLocalBasePath.
            if volume_off != 0 {
                if volume_off < header || volume_off + 0x10 > size {
                    return Err("VolumeID offset out of range".into());
                }
                let volume_size = lnk_u32(region, volume_off).ok_or("truncated VolumeID")? as usize;
                if volume_size < 0x10 || volume_off + volume_size > size {
                    return Err("VolumeID size out of range".into());
                }
                if lnk_u32(region, volume_off + 4).unwrap_or(99) > 6 {
                    return Err("VolumeID drive type out of range".into());
                }
                let label_off = lnk_u32(region, volume_off + 12).unwrap_or(0) as usize;
                if label_off != 0 && label_off >= volume_size {
                    return Err("VolumeID label offset out of range".into());
                }
            }
            let base = field(local_off, local_u_off)?
                .filter(|b| !b.is_empty())
                .ok_or("LinkInfo claims a local base path but carries none")?;
            link_info_target = Some(join_windows_path(&base, &suffix));
        } else if volume_off != 0 || local_off != 0 || local_u_off != 0 {
            return Err("LinkInfo carries a local path its flags deny".into());
        }
        if link_flags & 0b10 != 0 {
            // CommonNetworkRelativeLinkAndPathSuffix.
            if network_off < header || network_off + 0x14 > size {
                return Err("network link offset out of range".into());
            }
            let net_size = lnk_u32(region, network_off).ok_or("truncated network link")? as usize;
            if net_size < 0x14 || network_off + net_size > size {
                return Err("network link size out of range".into());
            }
            let net = &region[network_off..network_off + net_size];
            let net_flags = lnk_u32(net, 4).ok_or("truncated network link")?;
            if net_flags & !0b11 != 0 {
                return Err("network link flags out of range".into());
            }
            let net_name_off = lnk_u32(net, 8).unwrap_or(0) as usize;
            let device_off = lnk_u32(net, 12).unwrap_or(0) as usize;
            // Unicode offsets are present exactly when the
            // strings start past the 0x14 header (they occupy
            // 0x14..0x1C), per MS-SHLLINK.
            let (net_name_u_off, device_u_off) = if net_name_off > 0x14 {
                if net_size < 0x1C {
                    return Err("network link size out of range".into());
                }
                (
                    lnk_u32(net, 20).unwrap_or(0) as usize,
                    lnk_u32(net, 24).unwrap_or(0) as usize,
                )
            } else {
                (0, 0)
            };
            let net_field = |ansi_off: usize, uni_off: usize| -> Result<Option<String>, String> {
                if (ansi_off != 0 && ansi_off < 0x14) || (uni_off != 0 && uni_off < 0x1C) {
                    return Err("network link string offset inside its header".into());
                }
                pick_spelling(
                    (ansi_off != 0)
                        .then(|| lnk_ansi_z(net, ansi_off))
                        .transpose()?,
                    (uni_off != 0)
                        .then(|| lnk_utf16_z(net, uni_off))
                        .transpose()?,
                )
            };
            let net_name = net_field(net_name_off, net_name_u_off)?
                .filter(|n| !n.is_empty())
                .ok_or("network link carries no net name")?;
            if !net_name.starts_with("\\\\") || net_name[2..].trim_matches('\\').is_empty() {
                return Err("network link net name is not a UNC path".into());
            }
            if net_flags & 0b01 != 0 {
                let device = net_field(device_off, device_u_off)?
                    .filter(|d| !d.is_empty())
                    .ok_or("network link claims a device name but carries none")?;
                let mut chars = device.chars();
                let valid = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
                    && chars.next() == Some(':')
                    && chars.next().is_none();
                if !valid {
                    return Err("network link device name is not a drive".into());
                }
                out.device_name = Some(device);
            } else if device_off != 0 || device_u_off != 0 {
                return Err("network link carries a device name its flags deny".into());
            }
            let network_target = join_windows_path(&net_name, &suffix);
            match &link_info_target {
                // Local and network spellings of one target:
                // they must at least agree on the suffix tail
                // is not checkable (drive vs UNC), so the
                // local path stays primary and the network
                // name is not silently substituted.
                Some(_) => {}
                None => link_info_target = Some(network_target),
            }
        } else if network_off != 0 {
            return Err("LinkInfo carries a network link its flags deny".into());
        }
        pos += size;
    }

    // StringData, in the fixed MS-SHLLINK order.
    let read_string_data = |pos: &mut usize| -> Result<Option<String>, String> {
        let count = usize::from(lnk_u16(bytes, *pos).ok_or("truncated StringData")?);
        if count > MAX_LNK_FIELD_CHARS {
            return Err("StringData field is too long".into());
        }
        let start = *pos + 2;
        let byte_len = if unicode { count * 2 } else { count };
        let raw = bytes
            .get(start..start + byte_len)
            .ok_or("StringData overruns the file")?;
        *pos = start + byte_len;
        let text = if unicode {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).map_err(|_| "StringData is not valid UTF-16".to_string())?
        } else {
            ansi_text(raw)
        };
        check_lnk_text(&text)?;
        Ok((!text.is_empty()).then_some(text))
    };
    if flags & FLAG_HAS_NAME != 0 {
        out.comment = read_string_data(&mut pos)?;
    }
    if flags & FLAG_HAS_RELATIVE_PATH != 0 {
        out.relative_path = read_string_data(&mut pos)?;
    }
    if flags & FLAG_HAS_WORKING_DIR != 0 {
        out.working_directory = read_string_data(&mut pos)?;
    }
    if flags & FLAG_HAS_ARGUMENTS != 0 {
        out.arguments = read_string_data(&mut pos)?;
    }
    if flags & FLAG_HAS_ICON_LOCATION != 0 {
        out.icon_location = read_string_data(&mut pos)?;
    }

    // ExtraData blocks until the terminal block. A file that
    // ends right after StringData is tolerated (some writers
    // omit ExtraData); anything present must parse whole.
    let mut env_target: Option<String> = None;
    let mut env_icon: Option<String> = None;
    let mut seen_signatures: Vec<u32> = Vec::new();
    while pos < bytes.len() {
        let block_size = lnk_u32(bytes, pos).ok_or("truncated extra-data block")? as usize;
        if block_size == 0 {
            if pos + 4 != bytes.len() {
                return Err("bytes after the shortcut terminal block".into());
            }
            pos += 4;
            break;
        }
        if block_size < 8 || pos + block_size > bytes.len() {
            return Err("extra-data block size out of range".into());
        }
        let signature = lnk_u32(bytes, pos + 4).ok_or("truncated extra-data block")?;
        if seen_signatures.contains(&signature) {
            return Err("duplicate extra-data block".into());
        }
        seen_signatures.push(signature);
        if let Some(expected) = fixed_extra_block_size(signature) {
            if block_size != expected {
                return Err("extra-data block size does not match its signature".into());
            }
        }
        let block = &bytes[pos..pos + block_size];
        match signature {
            0xA000_0001 => env_target = env_block_text(block)?,
            0xA000_0007 => env_icon = env_block_text(block)?,
            0xA000_0008 => {
                // ShimDataBlock: one NUL-terminated UTF-16
                // string filling the block.
                let _ = lnk_utf16_z(block, 8)?;
            }
            _ => {}
        }
        pos += block_size;
    }
    if pos != bytes.len() {
        return Err("shortcut does not parse to its end".into());
    }
    if flags & FLAG_HAS_EXP_STRING != 0 && env_target.is_none() {
        return Err("shortcut claims an environment target but carries none".into());
    }
    if flags & FLAG_HAS_EXP_ICON != 0 && env_icon.is_none() {
        return Err("shortcut claims an environment icon but carries none".into());
    }
    if out.icon_location.is_none() {
        out.icon_location = env_icon;
    }

    let prefer_env = flags & FLAG_PREFER_ENVIRONMENT_PATH != 0;
    if prefer_env {
        if let Some(target) = env_target.clone() {
            out.target = target;
            out.target_from_environment = true;
        }
    }
    if out.target.is_empty() {
        if let Some(target) = link_info_target {
            out.target = target;
        } else if let Some(target) = env_target {
            out.target = target;
            out.target_from_environment = true;
        } else if let Some(relative) = out.relative_path.clone() {
            out.target = relative;
            out.target_is_relative = true;
        } else {
            return Err("shortcut carries no target".into());
        }
    }
    check_lnk_text(&out.target)?;
    if out.target.trim().is_empty() {
        return Err("shortcut target is empty".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_dict() -> Vec<(String, PlistValue)> {
        vec![
            (
                "Label".into(),
                PlistValue::String("com.example.Sync".into()),
            ),
            (
                "ProgramArguments".into(),
                PlistValue::Array(vec![
                    PlistValue::String("/usr/local/bin/sync".into()),
                    PlistValue::String("--daemon".into()),
                ]),
            ),
            ("RunAtLoad".into(), PlistValue::Bool(true)),
            ("StartInterval".into(), PlistValue::Integer(3600)),
            (
                "EnvironmentVariables".into(),
                PlistValue::Dict(vec![(
                    "PATH".into(),
                    PlistValue::String("/usr/bin:/bin".into()),
                )]),
            ),
            ("Note".into(), PlistValue::String("café — sync".into())),
            ("Blob".into(), PlistValue::Data(vec![0, 1, 2, 250])),
            ("When".into(), PlistValue::Date(700_000_000.0)),
            ("Ratio".into(), PlistValue::Real(1.5)),
            ("Uid".into(), PlistValue::Uid(42)),
        ]
    }

    #[test]
    fn binary_plist_round_trips_and_toggles_disabled() {
        let bytes = write_binary_plist_dict(&agent_dict()).unwrap();
        assert!(bytes.starts_with(b"bplist00"));
        assert_eq!(parse_binary_plist_dict(&bytes).unwrap(), agent_dict());
        // Toggle inserts Disabled and preserves every value.
        let off = set_binary_plist_disabled(&bytes, true).unwrap();
        let parsed = parse_binary_plist_dict(&off).unwrap();
        assert_eq!(
            parsed.iter().find(|(k, _)| k == "Disabled").map(|(_, v)| v),
            Some(&PlistValue::Bool(true))
        );
        for (key, value) in agent_dict() {
            assert_eq!(
                parsed.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
                Some(&value),
                "{key} preserved"
            );
        }
        // And back.
        let on = set_binary_plist_disabled(&off, false).unwrap();
        assert_eq!(
            parse_binary_plist_dict(&on)
                .unwrap()
                .iter()
                .find(|(k, _)| k == "Disabled")
                .map(|(_, v)| v.clone()),
            Some(PlistValue::Bool(false))
        );
        // Non-boolean Disabled and label-less dicts refuse.
        let mut bad = agent_dict();
        bad.push(("Disabled".into(), PlistValue::String("yes".into())));
        let bad = write_binary_plist_dict(&bad).unwrap();
        assert!(set_binary_plist_disabled(&bad, true).is_err());
        let no_label =
            write_binary_plist_dict(&[("RunAtLoad".into(), PlistValue::Bool(true))]).unwrap();
        assert!(set_binary_plist_disabled(&no_label, true).is_err());
        assert!(set_binary_plist_disabled(b"<plist></plist>", true).is_err());
    }

    #[test]
    fn binary_plist_reads_plistlib_writer_output() {
        // Generated by Python plistlib (FMT_BINARY), an
        // independent writer: sorted keys, UTF-16 string,
        // data/date/real/int/bool/dict/array values.
        let hex = "62706c6973743030da0102030405060708090a0b0c0d1011121516171854426c6f625844697361626c65645f1014456e7669726f6e6d656e745661726961626c6573554c6162656c544e6f74655f101050726f6772616d417267756d656e747355526174696f5952756e41744c6f61645d5374617274496e74657276616c545768656e430001fe08d10e0f54504154485d2f7573722f62696e3a2f62696e5f1016636f6d2e6578616d706c652e42696e61727953796e636400630061006600e9a213145f101a2f7573722f6c6f63616c2f62696e2f62696e6172792d73796e63582d2d6461656d6f6e234004000000000000091103843341c86d4ee0000000081d222b42484d6066707e8387888b909eb7c0c3e0e9f2f3f600000000000001010000000000000019000000000000000000000000000000ff";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let dict = parse_binary_plist_dict(&bytes).unwrap();
        let get = |k: &str| dict.iter().find(|(key, _)| key == k).map(|(_, v)| v);
        assert_eq!(
            get("Label"),
            Some(&PlistValue::String("com.example.BinarySync".into()))
        );
        assert_eq!(get("Disabled"), Some(&PlistValue::Bool(false)));
        assert_eq!(get("StartInterval"), Some(&PlistValue::Integer(900)));
        assert_eq!(get("Ratio"), Some(&PlistValue::Real(2.5)));
        assert_eq!(get("Blob"), Some(&PlistValue::Data(vec![0, 1, 0xFE])));
        assert_eq!(get("Note"), Some(&PlistValue::String("café".into())));
        assert!(matches!(get("When"), Some(PlistValue::Date(_))));
        // Toggling this foreign-written file preserves it.
        let off = set_binary_plist_disabled(&bytes, true).unwrap();
        let dict = parse_binary_plist_dict(&off).unwrap();
        assert_eq!(
            dict.iter().find(|(k, _)| k == "Disabled").map(|(_, v)| v),
            Some(&PlistValue::Bool(true))
        );
        assert_eq!(
            dict.iter().find(|(k, _)| k == "Blob").map(|(_, v)| v),
            Some(&PlistValue::Data(vec![0, 1, 0xFE]))
        );
    }

    #[test]
    fn binary_plist_hostile_inputs_refuse_without_panic() {
        let bytes = write_binary_plist_dict(&agent_dict()).unwrap();
        // Every truncation refuses (or, at full length, parses).
        for len in 0..bytes.len() {
            assert!(
                parse_binary_plist_dict(&bytes[..len]).is_none(),
                "len {len}"
            );
        }
        // Single-byte mutations never panic.
        for i in 0..bytes.len() {
            for delta in [1u8, 0x80, 0xFF] {
                let mut mutated = bytes.clone();
                mutated[i] = mutated[i].wrapping_add(delta);
                let _ = parse_binary_plist_dict(&mutated);
            }
        }
        // Duplicate keys refuse whole.
        let dup = vec![
            ("Label".into(), PlistValue::String("a".into())),
            ("Label".into(), PlistValue::String("b".into())),
        ];
        assert!(write_binary_plist_dict(&dup).is_none());
        // A self-referential array (object 0 references
        // itself) is stopped by depth/budget, not a hang:
        // hand-build root dict -> array -> itself via the
        // writer's shape is impossible, so mutate a ref.
        let nested = write_binary_plist_dict(&[(
            "A".into(),
            PlistValue::Array(vec![PlistValue::Array(vec![PlistValue::Integer(1)])]),
        )])
        .unwrap();
        let mut cyclic = nested.clone();
        // Point the inner array's ref back at the outer array
        // object (index 2 in flatten order: dict, key, array,
        // inner array, int). The ref byte sits in the outer
        // array object; find the trailer to locate objects.
        let trailer = &cyclic[cyclic.len() - 32..];
        let offset_table = be_uint(&trailer[24..32]) as usize;
        let offset_size = usize::from(trailer[6]);
        let outer_at = be_uint(&cyclic[offset_table + 2 * offset_size..][..offset_size]) as usize;
        cyclic[outer_at + 1] = 2; // outer array now contains itself
        assert!(parse_binary_plist_dict(&cyclic).is_none());
    }

    // ---- .lnk fixture builder (test-only writer) ----

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn utf16z(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in s.encode_utf16().chain(std::iter::once(0)) {
            push_u16(&mut out, unit);
        }
        out
    }

    struct LnkFixture {
        flags: u32,
        link_info: Vec<u8>,
        string_data: Vec<(u32, String)>, // flag, value, in order
        extra: Vec<u8>,
        id_list: bool,
    }

    fn build_lnk(f: &LnkFixture) -> Vec<u8> {
        let mut flags = f.flags;
        if f.id_list {
            flags |= FLAG_HAS_ID_LIST;
        }
        if !f.link_info.is_empty() {
            flags |= FLAG_HAS_LINK_INFO;
        }
        for (flag, _) in &f.string_data {
            flags |= flag;
        }
        let mut out = Vec::new();
        push_u32(&mut out, LNK_HEADER_SIZE as u32);
        out.extend_from_slice(&LNK_CLSID);
        push_u32(&mut out, flags);
        push_u32(&mut out, 0); // attributes
        out.extend_from_slice(&[0u8; 24]); // FILETIMEs
        push_u32(&mut out, 0); // file size
        push_u32(&mut out, 0); // icon index
        push_u32(&mut out, 1); // show command
        push_u16(&mut out, 0); // hot key
        push_u16(&mut out, 0);
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
        assert_eq!(out.len(), LNK_HEADER_SIZE);
        if f.id_list {
            // One item (size 4) + terminal.
            push_u16(&mut out, 6);
            push_u16(&mut out, 4);
            out.extend_from_slice(&[0x1F, 0x50]);
            push_u16(&mut out, 0);
        }
        out.extend_from_slice(&f.link_info);
        for (_, value) in &f.string_data {
            let units: Vec<u16> = value.encode_utf16().collect();
            push_u16(&mut out, units.len() as u16);
            for unit in units {
                push_u16(&mut out, unit);
            }
        }
        out.extend_from_slice(&f.extra);
        push_u32(&mut out, 0); // terminal
        out
    }

    fn local_link_info(base: &str, suffix: &str) -> Vec<u8> {
        // Header 0x24 with Unicode offsets; ANSI placeholders
        // empty, like the core writer emits.
        let base_u = utf16z(base);
        let suffix_u = utf16z(suffix);
        let header = 0x24usize;
        let empty_ansi = header;
        let base_off = empty_ansi + 1;
        let suffix_off = base_off + base_u.len();
        let size = suffix_off + suffix_u.len();
        let mut out = Vec::new();
        push_u32(&mut out, size as u32);
        push_u32(&mut out, header as u32);
        push_u32(&mut out, 0b01);
        push_u32(&mut out, 0); // volume
        push_u32(&mut out, empty_ansi as u32);
        push_u32(&mut out, 0); // network
        push_u32(&mut out, empty_ansi as u32);
        push_u32(&mut out, base_off as u32);
        push_u32(&mut out, suffix_off as u32);
        out.push(0);
        out.extend_from_slice(&base_u);
        out.extend_from_slice(&suffix_u);
        out
    }

    fn env_block(signature: u32, target: &str) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, 0x314);
        push_u32(&mut out, signature);
        let mut ansi = target.as_bytes().to_vec();
        ansi.resize(260, 0);
        out.extend_from_slice(&ansi);
        let mut uni = utf16z(target);
        uni.resize(520, 0);
        out.extend_from_slice(&uni);
        out
    }

    #[test]
    fn lnk_local_target_arguments_and_string_data() {
        let bytes = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE,
            link_info: local_link_info(r"C:\Program Files\Sync", "sync.exe"),
            string_data: vec![
                (FLAG_HAS_NAME, "Sync Thing".into()),
                (FLAG_HAS_RELATIVE_PATH, r"..\Sync\sync.exe".into()),
                (FLAG_HAS_WORKING_DIR, r"C:\Program Files\Sync".into()),
                (FLAG_HAS_ARGUMENTS, "--daemon --token=secret".into()),
                (
                    FLAG_HAS_ICON_LOCATION,
                    r"C:\Program Files\Sync\sync.ico".into(),
                ),
            ],
            extra: Vec::new(),
            id_list: true,
        });
        let parsed = parse_windows_shortcut(&bytes).unwrap();
        assert_eq!(parsed.target, r"C:\Program Files\Sync\sync.exe");
        assert!(!parsed.target_is_relative && !parsed.target_from_environment);
        assert_eq!(parsed.comment.as_deref(), Some("Sync Thing"));
        assert_eq!(parsed.arguments.as_deref(), Some("--daemon --token=secret"));
        assert_eq!(
            parsed.working_directory.as_deref(),
            Some(r"C:\Program Files\Sync")
        );
        assert_eq!(parsed.show_command, 1);
    }

    #[test]
    fn lnk_network_and_environment_targets() {
        // Network link: UNC net name + suffix, device Z:.
        let net_name = r"\\fileserver\team";
        let device = "Z:";
        let suffix = r"tools\agent.exe";
        // CNRL with Unicode offsets (strings past 0x1C).
        let net_name_u = utf16z(net_name);
        let device_u = utf16z(device);
        let cnrl_header = 0x1Cusize;
        let net_name_off = cnrl_header;
        let device_off = net_name_off + net_name_u.len();
        let cnrl_size = device_off + device_u.len();
        let mut cnrl = Vec::new();
        push_u32(&mut cnrl, cnrl_size as u32);
        push_u32(&mut cnrl, 0b01); // ValidDevice
        push_u32(&mut cnrl, cnrl_header as u32); // ANSI net name placeholder offset
        push_u32(&mut cnrl, cnrl_header as u32);
        push_u32(&mut cnrl, 0x0002_0000); // provider type
        push_u32(&mut cnrl, net_name_off as u32);
        push_u32(&mut cnrl, device_off as u32);
        // ANSI spellings are the empty placeholder byte at
        // cnrl_header would clash with Unicode data; instead
        // point ANSI offsets at a trailing empty string.
        let empty_at = cnrl_size;
        cnrl[8..12].copy_from_slice(&(empty_at as u32).to_le_bytes());
        cnrl[12..16].copy_from_slice(&(empty_at as u32).to_le_bytes());
        cnrl.extend_from_slice(&net_name_u);
        cnrl.extend_from_slice(&device_u);
        cnrl.push(0);
        let cnrl_size = cnrl.len();
        cnrl[0..4].copy_from_slice(&(cnrl_size as u32).to_le_bytes());

        let suffix_u = utf16z(suffix);
        let header = 0x24usize;
        let network_off = header + 1;
        let suffix_off = network_off + cnrl_size;
        let size = suffix_off + suffix_u.len();
        let mut link_info = Vec::new();
        push_u32(&mut link_info, size as u32);
        push_u32(&mut link_info, header as u32);
        push_u32(&mut link_info, 0b10);
        push_u32(&mut link_info, 0);
        push_u32(&mut link_info, 0);
        push_u32(&mut link_info, network_off as u32);
        push_u32(&mut link_info, header as u32); // empty ANSI suffix
        push_u32(&mut link_info, 0);
        push_u32(&mut link_info, suffix_off as u32);
        link_info.push(0);
        link_info.extend_from_slice(&cnrl);
        link_info.extend_from_slice(&suffix_u);

        let bytes = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE,
            link_info,
            string_data: Vec::new(),
            extra: Vec::new(),
            id_list: false,
        });
        let parsed = parse_windows_shortcut(&bytes).unwrap();
        assert_eq!(parsed.target, r"\\fileserver\team\tools\agent.exe");
        assert_eq!(parsed.device_name.as_deref(), Some("Z:"));

        // Environment target, preferred over LinkInfo when
        // the header says so; verbatim, never expanded.
        let bytes = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE | FLAG_HAS_EXP_STRING | FLAG_PREFER_ENVIRONMENT_PATH,
            link_info: local_link_info(r"C:\Sync", "sync.exe"),
            string_data: Vec::new(),
            extra: env_block(0xA000_0001, r"%ProgramFiles%\Sync\sync.exe"),
            id_list: false,
        });
        let parsed = parse_windows_shortcut(&bytes).unwrap();
        assert_eq!(parsed.target, r"%ProgramFiles%\Sync\sync.exe");
        assert!(parsed.target_from_environment);

        // Relative-path-only shortcut.
        let bytes = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE,
            link_info: Vec::new(),
            string_data: vec![(FLAG_HAS_RELATIVE_PATH, r"..\Sync\sync.exe".into())],
            extra: Vec::new(),
            id_list: false,
        });
        let parsed = parse_windows_shortcut(&bytes).unwrap();
        assert_eq!(parsed.target, r"..\Sync\sync.exe");
        assert!(parsed.target_is_relative);
    }

    #[test]
    fn lnk_hostile_inputs_refuse_without_panic() {
        let bytes = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE | FLAG_HAS_EXP_STRING,
            link_info: local_link_info(r"C:\Sync", "sync.exe"),
            string_data: vec![(FLAG_HAS_ARGUMENTS, "--daemon".into())],
            extra: env_block(0xA000_0001, r"%ProgramFiles%\Sync\sync.exe"),
            id_list: true,
        });
        assert!(parse_windows_shortcut(&bytes).is_ok());
        for len in 0..bytes.len() {
            let _ = parse_windows_shortcut(&bytes[..len]); // never panics
        }
        for i in 0..bytes.len() {
            let mut mutated = bytes.clone();
            mutated[i] = mutated[i].wrapping_add(0x5A);
            let _ = parse_windows_shortcut(&mutated);
        }
        // Named refusals.
        assert!(parse_windows_shortcut(b"fake shortcut bytes").is_err());
        let mut bad_clsid = bytes.clone();
        bad_clsid[4] ^= 0xFF;
        assert!(parse_windows_shortcut(&bad_clsid).is_err());
        // Trailing bytes after the terminal block.
        let mut trailing = bytes.clone();
        trailing.extend_from_slice(b"junk");
        assert!(parse_windows_shortcut(&trailing).is_err());
        // Duplicate extra-data block.
        let dup = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE,
            link_info: local_link_info(r"C:\Sync", "sync.exe"),
            string_data: Vec::new(),
            extra: [
                env_block(0xA000_0001, r"C:\Sync\sync.exe"),
                env_block(0xA000_0001, r"C:\Sync\sync.exe"),
            ]
            .concat(),
            id_list: false,
        });
        assert!(parse_windows_shortcut(&dup).is_err());
        // HasExpString without the block.
        let missing_env = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE | FLAG_HAS_EXP_STRING,
            link_info: local_link_info(r"C:\Sync", "sync.exe"),
            string_data: Vec::new(),
            extra: Vec::new(),
            id_list: false,
        });
        assert!(parse_windows_shortcut(&missing_env).is_err());
        // No target anywhere.
        let no_target = build_lnk(&LnkFixture {
            flags: FLAG_IS_UNICODE,
            link_info: Vec::new(),
            string_data: vec![(FLAG_HAS_NAME, "Just a name".into())],
            extra: Vec::new(),
            id_list: false,
        });
        assert!(parse_windows_shortcut(&no_target).is_err());
    }
}
