//! TNEF (`winmail.dat`, MS-OXTNEF) decoding (Leap-28).
//!
//! Outlook/Exchange wrap rich text and attachments in a
//! `application/ms-tnef` part that every other client used to
//! show as an opaque `winmail.dat`. This module decodes it:
//! message-level attributes (subject, body, dates, sender),
//! the MAPI property block (`attMAPIProps`: subject, plain /
//! HTML / RTF-compressed body, sender, message class), and
//! attachment-level attributes (`attAttachTitle` +
//! `attAttachData` + per-attachment MAPI props such as
//! `PR_ATTACH_LONG_FILENAME` / `PR_ATTACH_MIME_TAG`).
//! Compressed RTF (MS-OXRTFCP LZFu) is decompressed with the
//! standard 4096-byte ring dictionary and then reduced to
//! plain text for the reading pane; the raw RTF is kept for
//! callers that want it.
//!
//! Honest scope and safety:
//! - Bounded everywhere: input, attribute count, per-attribute
//!   and total attachment bytes, MAPI property count, RTF
//!   output. A hostile part cannot make us allocate unbounded
//!   memory, and every truncation/mutation path is an error
//!   value, never a panic (swept in tests).
//! - Attribute checksums are verified; a mismatch is a named
//!   warning and that attribute is skipped, not trusted.
//! - Embedded OLE objects (`attAttachMetaFile`, attach type 2)
//!   are reported by name and never executed or rendered.
//! - Nothing here is authentication: TNEF content is sender
//!   supplied, exactly like the rest of the message.

pub const MAX_TNEF_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TNEF_ATTRIBUTES: usize = 4096;
pub const MAX_TNEF_ATTACHMENTS: usize = 64;
pub const MAX_TNEF_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_TNEF_TOTAL_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TNEF_MAPI_PROPS: usize = 1024;
pub const MAX_RTF_BYTES: usize = 8 * 1024 * 1024;

const TNEF_SIGNATURE: u32 = 0x223e_9f78;
const LVL_MESSAGE: u8 = 0x01;
const LVL_ATTACHMENT: u8 = 0x02;

// Attribute ids (MS-OXTNEF section 2.1.3).
const ATT_FROM: u32 = 0x0000_8000;
const ATT_SUBJECT: u32 = 0x0001_8004;
const ATT_DATE_SENT: u32 = 0x0005_8005;
const ATT_DATE_RECD: u32 = 0x0005_8006;
const ATT_MESSAGE_CLASS: u32 = 0x0007_8008;
const ATT_BODY: u32 = 0x0002_800c;
const ATT_PRIORITY: u32 = 0x0004_800d;
const ATT_ATTACH_DATA: u32 = 0x0006_800f;
const ATT_ATTACH_TITLE: u32 = 0x0001_8010;
const ATT_ATTACH_METAFILE: u32 = 0x0006_8011;
const ATT_ATTACH_CREATE_DATE: u32 = 0x0005_8012;
const ATT_ATTACH_MODIFY_DATE: u32 = 0x0005_8013;
const ATT_DATE_MODIFIED: u32 = 0x0005_8020;
const ATT_ATTACH_TRANSPORT_FILENAME: u32 = 0x0001_9001;
const ATT_ATTACH_REND_DATA: u32 = 0x0002_9002;
const ATT_MAPI_PROPS: u32 = 0x0003_9003;
const ATT_RECIP_TABLE: u32 = 0x0003_9004;
const ATT_ATTACHMENT: u32 = 0x0005_9005;
const ATT_TNEF_VERSION: u32 = 0x0008_9006;
const ATT_OEM_CODEPAGE: u32 = 0x0006_9007;

// MAPI property ids we surface (MS-OXPROPS).
const PR_MESSAGE_CLASS: u16 = 0x001a;
const PR_SUBJECT: u16 = 0x0037;
const PR_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PR_SENDER_NAME: u16 = 0x0c1a;
const PR_SENDER_EMAIL: u16 = 0x0c1f;
const PR_DISPLAY_TO: u16 = 0x0e04;
const PR_DISPLAY_CC: u16 = 0x0e03;
const PR_BODY: u16 = 0x1000;
const PR_RTF_COMPRESSED: u16 = 0x1009;
const PR_HTML: u16 = 0x1013;
const PR_CREATION_TIME: u16 = 0x3007;
const PR_LAST_MODIFICATION_TIME: u16 = 0x3008;
const PR_ATTACH_DATA: u16 = 0x3701;
const PR_ATTACH_EXTENSION: u16 = 0x3703;
const PR_ATTACH_FILENAME: u16 = 0x3704;
const PR_ATTACH_METHOD: u16 = 0x3705;
const PR_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PR_ATTACH_MIME_TAG: u16 = 0x370e;
const PR_ATTACH_CONTENT_ID: u16 = 0x3712;
const PR_ATTACH_FLAGS: u16 = 0x3714;
const PR_ATTACH_SIZE: u16 = 0x0e20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TnefAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    /// Declared size when the data itself was not carried
    /// (oversized / OLE / embedded message), so the UI can
    /// show an honest metadata row instead of a fake file.
    pub declared_size: u64,
    pub content_id: Option<String>,
    pub created_unix: Option<i64>,
    pub modified_unix: Option<i64>,
    /// True for OLE / embedded-message attachments we name
    /// but never decode or execute.
    pub embedded: bool,
    pub hidden: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TnefMessage {
    pub subject: Option<String>,
    pub body_text: Option<String>,
    pub body_html: Option<String>,
    /// Decompressed RTF source, when `PR_RTF_COMPRESSED` was
    /// present and decoded cleanly.
    pub body_rtf: Option<String>,
    pub sender_name: Option<String>,
    pub sender_email: Option<String>,
    pub display_to: Option<String>,
    pub display_cc: Option<String>,
    pub message_class: Option<String>,
    pub date_sent_unix: Option<i64>,
    pub date_received_unix: Option<i64>,
    pub priority: Option<i64>,
    pub tnef_version: Option<String>,
    pub codepage: Option<u32>,
    pub attachments: Vec<TnefAttachment>,
    pub warnings: Vec<String>,
}

impl TnefMessage {
    pub fn summary(&self) -> String {
        format!(
            "Outlook TNEF (winmail.dat) decoded: {} attachment(s){}{}",
            self.attachments.len(),
            if self.body_rtf.is_some() {
                ", RTF body recovered"
            } else if self.body_text.is_some() {
                ", text body recovered"
            } else {
                ""
            },
            if self.warnings.is_empty() {
                String::new()
            } else {
                format!(", {} warning(s)", self.warnings.len())
            }
        )
    }
}

/// True when the bytes start with the TNEF signature.
pub fn is_tnef(data: &[u8]) -> bool {
    data.len() >= 6 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == TNEF_SIGNATURE
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or_else(|| "truncated TNEF stream".to_string())?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

/// TNEF date: seven little-endian u16s (year, month, day,
/// hour, minute, second, day-of-week), local time with no
/// zone; converted as if UTC and labelled as such by callers.
fn tnef_date(value: &[u8]) -> Option<i64> {
    if value.len() < 14 {
        return None;
    }
    let f = |i: usize| u16::from_le_bytes([value[i * 2], value[i * 2 + 1]]) as i64;
    civil_to_unix(f(0), f(1), f(2), f(3), f(4), f(5))
}

pub(crate) fn civil_to_unix(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(1970..=2100).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y_adj = if mo <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + s)
}

/// FILETIME (100ns ticks since 1601) to Unix seconds.
fn filetime_to_unix(ticks: u64) -> Option<i64> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let secs = (ticks / 10_000_000) as i64;
    let unix = secs.checked_sub(EPOCH_DIFF_SECS)?;
    if (0..=4_102_444_800).contains(&unix) {
        Some(unix)
    } else {
        None
    }
}

fn decode_string8(bytes: &[u8]) -> String {
    // PT_STRING8 is in the message codepage; Windows-1252 is
    // the overwhelmingly common Outlook default and a strict
    // superset of ASCII for the printable range we keep.
    bytes
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| match b {
            0x80 => '\u{20ac}',
            0x82 => '\u{201a}',
            0x83 => '\u{0192}',
            0x84 => '\u{201e}',
            0x85 => '\u{2026}',
            0x86 => '\u{2020}',
            0x87 => '\u{2021}',
            0x88 => '\u{02c6}',
            0x89 => '\u{2030}',
            0x8a => '\u{0160}',
            0x8b => '\u{2039}',
            0x8c => '\u{0152}',
            0x8e => '\u{017d}',
            0x91 => '\u{2018}',
            0x92 => '\u{2019}',
            0x93 => '\u{201c}',
            0x94 => '\u{201d}',
            0x95 => '\u{2022}',
            0x96 => '\u{2013}',
            0x97 => '\u{2014}',
            0x98 => '\u{02dc}',
            0x99 => '\u{2122}',
            0x9a => '\u{0161}',
            0x9b => '\u{203a}',
            0x9c => '\u{0153}',
            0x9e => '\u{017e}',
            0x9f => '\u{0178}',
            _ => *b as char,
        })
        .collect()
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

#[derive(Clone, Debug)]
enum MapiValue {
    Long(i32),
    Bool(bool),
    String(String),
    Binary(Vec<u8>),
    Time(Option<i64>),
    Other,
}

#[derive(Clone, Debug)]
struct MapiProp {
    id: u16,
    value: MapiValue,
}

/// Parse a MAPI property block as carried by `attMAPIProps` /
/// `attAttachment` (MS-OXTNEF section 2.1.3.4.2): u32 count,
/// then tag + value per property. Named properties (id >=
/// 0x8000) carry a GUID + kind + name/id we skip correctly.
/// Unknown types stop the block with a warning rather than
/// guessing a length and desynchronising.
fn parse_mapi_props(data: &[u8], warnings: &mut Vec<String>) -> Vec<MapiProp> {
    let mut out = Vec::new();
    let mut r = Reader { data, pos: 0 };
    let count = match r.u32() {
        Ok(c) => c as usize,
        Err(_) => {
            warnings.push("MAPI property block truncated".into());
            return out;
        }
    };
    if count > MAX_TNEF_MAPI_PROPS {
        warnings.push(format!(
            "MAPI property count {count} exceeds the cap; block skipped"
        ));
        return out;
    }
    for _ in 0..count {
        let tag = match r.u32() {
            Ok(t) => t,
            Err(_) => {
                warnings.push("MAPI property block truncated".into());
                break;
            }
        };
        let prop_id = (tag >> 16) as u16;
        let prop_type = (tag & 0xffff) as u16;
        if prop_id >= 0x8000 {
            // Named property: GUID(16) + kind u8 + (lid u32 |
            // name length u32 + name padded to 4).
            if r.take(16).is_err() {
                warnings.push("named MAPI property truncated".into());
                break;
            }
            match r.u8() {
                Ok(0) => {
                    if r.take(4).is_err() {
                        break;
                    }
                }
                Ok(_) => {
                    let Ok(len) = r.u32() else { break };
                    let padded = ((len as usize) + 3) & !3;
                    if r.take(padded).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let multi = prop_type & 0x1000 != 0;
        let base_type = prop_type & !0x1000;
        let values: Result<Vec<MapiValue>, String> = (|| {
            let n = if multi { r.u32()? as usize } else { 1 };
            if n > 4096 {
                return Err("multi-value MAPI property too large".into());
            }
            let mut vals = Vec::new();
            for _ in 0..n {
                let v = match base_type {
                    0x0002 => MapiValue::Long(r.u16()? as i16 as i32), // PT_SHORT (in 4-byte slot below)
                    0x0003 => MapiValue::Long(r.u32()? as i32),        // PT_LONG
                    0x000b => MapiValue::Bool(r.u32()? != 0),          // PT_BOOLEAN
                    0x0014 => {
                        // PT_I8
                        let b = r.take(8)?;
                        MapiValue::Long(i64::from_le_bytes(b.try_into().unwrap()) as i32)
                    }
                    0x0040 => {
                        // PT_SYSTIME
                        let b = r.take(8)?;
                        MapiValue::Time(filetime_to_unix(u64::from_le_bytes(b.try_into().unwrap())))
                    }
                    0x001e | 0x001f | 0x0102 => {
                        // PT_STRING8 / PT_UNICODE / PT_BINARY:
                        // count u32 (1 for single), then per
                        // value length u32 + bytes padded to 4.
                        // In the multi case the outer count was
                        // already read; TNEF still writes an
                        // inner count of 1 per value in the
                        // single case only.
                        if !multi {
                            let _inner = r.u32()?;
                        }
                        let len = r.u32()? as usize;
                        if len > MAX_TNEF_BYTES {
                            return Err("MAPI value exceeds the size cap".into());
                        }
                        let padded = (len + 3) & !3;
                        let bytes = r.take(padded)?;
                        let bytes = &bytes[..len.min(bytes.len())];
                        match base_type {
                            0x001e => MapiValue::String(decode_string8(bytes)),
                            0x001f => MapiValue::String(decode_utf16le(bytes)),
                            _ => MapiValue::Binary(bytes.to_vec()),
                        }
                    }
                    0x000d => {
                        // PT_OBJECT: IID(16) + size u32 + data.
                        r.take(16)?;
                        let len = r.u32()? as usize;
                        if len > MAX_TNEF_BYTES {
                            return Err("embedded object exceeds the size cap".into());
                        }
                        r.take(len)?;
                        MapiValue::Other
                    }
                    0x0048 => {
                        // PT_CLSID
                        r.take(16)?;
                        MapiValue::Other
                    }
                    0x0004 | 0x000a => {
                        r.take(4)?;
                        MapiValue::Other
                    }
                    0x0005 | 0x0006 | 0x0007 => {
                        r.take(8)?;
                        MapiValue::Other
                    }
                    other => {
                        return Err(format!(
                            "unsupported MAPI property type 0x{other:04x}; rest of block skipped"
                        ))
                    }
                };
                // Fixed-size scalar values occupy an 8-byte
                // slot in TNEF MAPI blocks (value + padding),
                // except PT_I8/PT_SYSTIME/PT_DOUBLE which are
                // already 8. PT_SHORT was read as u16 above;
                // consume the rest of its slot.
                match base_type {
                    0x0002 => {
                        r.take(6)?;
                    }
                    0x0003 | 0x000b | 0x0004 | 0x000a => {
                        r.take(4)?;
                    }
                    _ => {}
                }
                vals.push(v);
            }
            Ok(vals)
        })();
        match values {
            Ok(vals) => {
                if let Some(first) = vals.into_iter().next() {
                    out.push(MapiProp {
                        id: prop_id,
                        value: first,
                    });
                }
            }
            Err(e) => {
                warnings.push(e);
                break;
            }
        }
    }
    out
}

fn prop_string(props: &[MapiProp], id: u16) -> Option<String> {
    props
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| match &p.value {
            MapiValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        })
}

fn prop_binary<'a>(props: &'a [MapiProp], id: u16) -> Option<&'a [u8]> {
    props
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| match &p.value {
            MapiValue::Binary(b) => Some(b.as_slice()),
            _ => None,
        })
}

fn prop_long(props: &[MapiProp], id: u16) -> Option<i64> {
    props
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| match &p.value {
            MapiValue::Long(v) => Some(*v as i64),
            MapiValue::Bool(b) => Some(*b as i64),
            _ => None,
        })
}

fn prop_time(props: &[MapiProp], id: u16) -> Option<i64> {
    props
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| match &p.value {
            MapiValue::Time(t) => *t,
            _ => None,
        })
}

/// MS-OXRTFCP compressed RTF (LZFu). Header: compressed size,
/// raw size, type (`0x414C454D` compressed / `0x414C454E`
/// uncompressed), CRC (not verified; bounds and the raw size
/// are enforced instead, and a mismatch is an error).
pub fn decompress_rtf(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 16 {
        return Err("compressed RTF header truncated".into());
    }
    let u32le = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
    let raw_size = u32le(4) as usize;
    let kind = u32le(8);
    if raw_size > MAX_RTF_BYTES {
        return Err("decompressed RTF exceeds the size cap".into());
    }
    if kind == 0x414c_454e {
        let body = &data[16..];
        if body.len() < raw_size {
            return Err("uncompressed RTF body truncated".into());
        }
        return Ok(body[..raw_size].to_vec());
    }
    if kind != 0x414c_454d {
        return Err(format!("unknown compressed-RTF type 0x{kind:08x}"));
    }
    const INIT_DICT: &[u8] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
    let mut dict = [b' '; 4096];
    dict[..INIT_DICT.len()].copy_from_slice(INIT_DICT);
    let mut write = INIT_DICT.len();
    let mut out: Vec<u8> = Vec::with_capacity(raw_size.min(MAX_RTF_BYTES));
    let mut pos = 16usize;
    while out.len() < raw_size {
        let Some(&control) = data.get(pos) else {
            return Err("compressed RTF stream truncated".into());
        };
        pos += 1;
        for bit in 0..8 {
            if out.len() >= raw_size {
                break;
            }
            if control & (1 << bit) == 0 {
                let Some(&b) = data.get(pos) else {
                    return Err("compressed RTF stream truncated".into());
                };
                pos += 1;
                out.push(b);
                dict[write] = b;
                write = (write + 1) & 4095;
            } else {
                let (Some(&hi), Some(&lo)) = (data.get(pos), data.get(pos + 1)) else {
                    return Err("compressed RTF stream truncated".into());
                };
                pos += 2;
                let offset = ((hi as usize) << 4) | ((lo as usize) >> 4);
                let length = ((lo as usize) & 0x0f) + 2;
                if offset == write {
                    // End marker.
                    if out.len() != raw_size {
                        return Err(format!(
                            "compressed RTF ended at {} of {raw_size} bytes",
                            out.len()
                        ));
                    }
                    return Ok(out);
                }
                for i in 0..length {
                    if out.len() >= raw_size {
                        break;
                    }
                    let b = dict[(offset + i) & 4095];
                    out.push(b);
                    dict[write] = b;
                    write = (write + 1) & 4095;
                }
            }
        }
    }
    Ok(out)
}

/// Reduce RTF source to plain text for the reading pane:
/// destination groups (fonttbl/colortbl/info/...) skipped,
/// `\par`/`\line` become newlines, `\tab` a tab, `\'xx`
/// Windows-1252 bytes and `\uN` Unicode decoded, escaped
/// braces/backslash literal. Formatting is dropped, never
/// interpreted as markup.
pub fn rtf_to_text(rtf: &str) -> String {
    const SKIP_DESTINATIONS: &[&str] = &[
        "fonttbl",
        "colortbl",
        "stylesheet",
        "info",
        "pict",
        "object",
        "header",
        "footer",
        "footnote",
        "annotation",
        "themedata",
        "colorschememapping",
        "latentstyles",
        "datastore",
        "generator",
        "filetbl",
        "revtbl",
        "rsidtbl",
        "listtable",
        "listoverridetable",
    ];
    let bytes = rtf.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    // Stack of (skip_this_group, uc_skip_count).
    let mut stack: Vec<bool> = vec![false];
    let mut uc_skip = 1usize;
    let mut pending_skip_chars = 0usize;
    while i < bytes.len() && out.len() < MAX_RTF_BYTES {
        let skipping = *stack.last().unwrap_or(&false);
        match bytes[i] {
            b'{' => {
                stack.push(skipping);
                i += 1;
            }
            b'}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'\'' => {
                        // \'xx hex byte.
                        let hex = rtf.get(i + 1..i + 3).unwrap_or("");
                        if let Ok(v) = u8::from_str_radix(hex, 16) {
                            if !skipping && pending_skip_chars == 0 {
                                out.push_str(&decode_string8(&[v]));
                            } else if pending_skip_chars > 0 {
                                pending_skip_chars -= 1;
                            }
                        }
                        i += 3;
                    }
                    b'{' | b'}' | b'\\' => {
                        if !skipping {
                            out.push(bytes[i] as char);
                        }
                        i += 1;
                    }
                    b'*' => {
                        // \* marks an ignorable destination; the
                        // following control word decides. Peek:
                        // if it names a known destination, skip
                        // this group; unknown \* destinations are
                        // skipped too (that is what \* means).
                        if let Some(top) = stack.last_mut() {
                            *top = true;
                        }
                        i += 1;
                    }
                    b'\r' | b'\n' => {
                        if !skipping {
                            out.push('\n');
                        }
                        i += 1;
                    }
                    c if c.is_ascii_alphabetic() => {
                        let start = i;
                        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word = &rtf[start..i];
                        let mut sign = 1i64;
                        if i < bytes.len() && bytes[i] == b'-' {
                            sign = -1;
                            i += 1;
                        }
                        let num_start = i;
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let number: Option<i64> = if num_start < i {
                            rtf[num_start..i].parse::<i64>().ok().map(|n| n * sign)
                        } else {
                            None
                        };
                        if i < bytes.len() && bytes[i] == b' ' {
                            i += 1; // delimiter space consumed
                        }
                        if SKIP_DESTINATIONS.contains(&word) {
                            if let Some(top) = stack.last_mut() {
                                *top = true;
                            }
                            continue;
                        }
                        if skipping {
                            continue;
                        }
                        match word {
                            "par" | "line" | "sect" | "page" => out.push('\n'),
                            "tab" => out.push('\t'),
                            "uc" => {
                                if let Some(n) = number {
                                    uc_skip = n.clamp(0, 8) as usize;
                                }
                            }
                            "u" => {
                                if let Some(n) = number {
                                    let code = if n < 0 { n + 65536 } else { n };
                                    if let Some(ch) =
                                        u32::try_from(code).ok().and_then(char::from_u32)
                                    {
                                        out.push(ch);
                                    }
                                    pending_skip_chars = uc_skip;
                                }
                            }
                            "emdash" => out.push('\u{2014}'),
                            "endash" => out.push('\u{2013}'),
                            "lquote" => out.push('\u{2018}'),
                            "rquote" => out.push('\u{2019}'),
                            "ldblquote" => out.push('\u{201c}'),
                            "rdblquote" => out.push('\u{201d}'),
                            "bullet" => out.push('\u{2022}'),
                            _ => {}
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            b'\r' | b'\n' => {
                i += 1; // raw line breaks are insignificant in RTF
            }
            _ => {
                // Copy one UTF-8 char (RTF body bytes are
                // usually ASCII / \'xx; lossy is fine here).
                // A control symbol or `\'x` escape can leave `i`
                // inside a multi-byte char: skip that byte
                // instead of slicing mid-char (which panics).
                let Some(rest) = rtf.get(i..) else {
                    i += 1;
                    continue;
                };
                let ch_len = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                if !skipping {
                    if pending_skip_chars > 0 {
                        pending_skip_chars -= 1;
                    } else {
                        out.push_str(&rest[..ch_len]);
                    }
                }
                i += ch_len;
            }
        }
    }
    // Collapse 3+ blank lines; trim trailing spaces per line.
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0;
    for line in out.lines() {
        let line = line.trim_end().to_string();
        if line.is_empty() {
            blank_run += 1;
            if blank_run > 1 {
                continue;
            }
        } else {
            blank_run = 0;
        }
        lines.push(line);
    }
    lines.join("\n").trim().to_string()
}

fn guess_content_type(filename: &str) -> String {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let ty = match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "txt" | "log" => "text/plain",
        "html" | "htm" => "text/html",
        "ics" => "text/calendar",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "zip" => "application/zip",
        "msg" => "application/vnd.ms-outlook",
        "eml" => "message/rfc822",
        _ => "application/octet-stream",
    };
    ty.to_string()
}

/// Decode a TNEF stream. Errors only for a non-TNEF or
/// structurally unreadable stream; per-attribute problems are
/// warnings with that attribute skipped.
pub fn decode_tnef(data: &[u8]) -> Result<TnefMessage, String> {
    if data.len() > MAX_TNEF_BYTES {
        return Err("TNEF part exceeds the size cap".into());
    }
    if !is_tnef(data) {
        return Err("not a TNEF (winmail.dat) stream: bad signature".into());
    }
    let mut r = Reader { data, pos: 4 };
    let _legacy_key = r.u16()?;
    let mut msg = TnefMessage::default();
    let mut current: Option<TnefAttachment> = None;
    let mut total_attachment_bytes = 0usize;
    let mut attributes = 0usize;

    let finish_attachment = |msg: &mut TnefMessage, current: &mut Option<TnefAttachment>| {
        if let Some(mut att) = current.take() {
            if att.filename.is_empty() {
                att.filename = format!("attachment-{}", msg.attachments.len() + 1);
            }
            if att.content_type.is_empty() {
                att.content_type = guess_content_type(&att.filename);
            }
            if att.declared_size == 0 {
                att.declared_size = att.data.len() as u64;
            }
            if msg.attachments.len() < MAX_TNEF_ATTACHMENTS {
                msg.attachments.push(att);
            } else {
                msg.warnings
                    .push("attachment count cap reached; extra attachments skipped".into());
            }
        }
    };

    while r.remaining() > 0 {
        attributes += 1;
        if attributes > MAX_TNEF_ATTRIBUTES {
            msg.warnings
                .push("attribute count cap reached; rest of TNEF skipped".into());
            break;
        }
        let level = match r.u8() {
            Ok(l) => l,
            Err(_) => break,
        };
        if level != LVL_MESSAGE && level != LVL_ATTACHMENT {
            msg.warnings.push(format!(
                "unknown TNEF attribute level 0x{level:02x}; stopped"
            ));
            break;
        }
        let (attr_id, len) = match (r.u32(), r.u32()) {
            (Ok(a), Ok(l)) => (a, l as usize),
            _ => {
                msg.warnings.push("truncated TNEF attribute header".into());
                break;
            }
        };
        if len > MAX_TNEF_BYTES {
            msg.warnings
                .push("TNEF attribute exceeds the size cap; stopped".into());
            break;
        }
        let value = match r.take(len) {
            Ok(v) => v,
            Err(_) => {
                msg.warnings.push("truncated TNEF attribute value".into());
                break;
            }
        };
        let checksum = match r.u16() {
            Ok(c) => c,
            Err(_) => {
                msg.warnings
                    .push("truncated TNEF attribute checksum".into());
                break;
            }
        };
        let computed = value.iter().fold(0u32, |acc, b| acc + *b as u32) & 0xffff;
        if computed as u16 != checksum {
            msg.warnings.push(format!(
                "TNEF attribute 0x{attr_id:08x} checksum mismatch; skipped"
            ));
            continue;
        }

        match (level, attr_id) {
            (LVL_MESSAGE, ATT_TNEF_VERSION) => {
                msg.tnef_version = Some(decode_string8(value));
            }
            (LVL_MESSAGE, ATT_OEM_CODEPAGE) if value.len() >= 8 => {
                msg.codepage = Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
            }
            (LVL_MESSAGE, ATT_SUBJECT) => {
                msg.subject = Some(decode_string8(value).trim().to_string());
            }
            (LVL_MESSAGE, ATT_BODY) => {
                msg.body_text = Some(
                    decode_string8(value)
                        .replace("\r\n", "\n")
                        .trim()
                        .to_string(),
                );
            }
            (LVL_MESSAGE, ATT_MESSAGE_CLASS) => {
                msg.message_class = Some(decode_string8(value).trim().to_string());
            }
            (LVL_MESSAGE, ATT_DATE_SENT) => msg.date_sent_unix = tnef_date(value),
            (LVL_MESSAGE, ATT_DATE_RECD) => msg.date_received_unix = tnef_date(value),
            (LVL_MESSAGE, ATT_DATE_MODIFIED) => {
                if msg.date_sent_unix.is_none() {
                    msg.date_sent_unix = tnef_date(value);
                }
            }
            (LVL_MESSAGE, ATT_PRIORITY) if value.len() >= 2 => {
                msg.priority = Some(u16::from_le_bytes([value[0], value[1]]) as i16 as i64);
            }
            (LVL_MESSAGE, ATT_FROM) => {
                // TRP: type u16, name len u16, address len u16,
                // then name + address (NUL padded).
                if value.len() >= 6 {
                    let name_len = u16::from_le_bytes([value[2], value[3]]) as usize;
                    let addr_len = u16::from_le_bytes([value[4], value[5]]) as usize;
                    let name = value.get(6..6 + name_len).unwrap_or(&[]);
                    let addr = value
                        .get(6 + name_len..6 + name_len + addr_len)
                        .unwrap_or(&[]);
                    let name = decode_string8(name).trim().to_string();
                    let addr = decode_string8(addr).trim().to_string();
                    if !name.is_empty() {
                        msg.sender_name = Some(name);
                    }
                    if addr.contains('@') {
                        msg.sender_email = Some(addr);
                    }
                }
            }
            (LVL_MESSAGE, ATT_MAPI_PROPS) | (LVL_MESSAGE, ATT_RECIP_TABLE) => {
                let props = parse_mapi_props(value, &mut msg.warnings);
                if attr_id == ATT_MAPI_PROPS {
                    if let Some(s) = prop_string(&props, PR_SUBJECT) {
                        msg.subject = Some(s);
                    }
                    if let Some(s) = prop_string(&props, PR_BODY) {
                        msg.body_text = Some(s.replace("\r\n", "\n").trim().to_string());
                    }
                    if let Some(html) = prop_binary(&props, PR_HTML) {
                        msg.body_html = Some(String::from_utf8_lossy(html).trim().to_string());
                    } else if let Some(s) = prop_string(&props, PR_HTML) {
                        msg.body_html = Some(s);
                    }
                    if let Some(rtf) = prop_binary(&props, PR_RTF_COMPRESSED) {
                        match decompress_rtf(rtf) {
                            Ok(raw) => {
                                let text = String::from_utf8_lossy(&raw).into_owned();
                                if msg.body_text.is_none() {
                                    let plain = rtf_to_text(&text);
                                    if !plain.is_empty() {
                                        msg.body_text = Some(plain);
                                    }
                                }
                                msg.body_rtf = Some(text);
                            }
                            Err(e) => msg.warnings.push(format!("RTF body not recovered: {e}")),
                        }
                    }
                    msg.sender_name =
                        prop_string(&props, PR_SENDER_NAME).or(msg.sender_name.take());
                    msg.sender_email =
                        prop_string(&props, PR_SENDER_EMAIL).or(msg.sender_email.take());
                    msg.display_to = prop_string(&props, PR_DISPLAY_TO);
                    msg.display_cc = prop_string(&props, PR_DISPLAY_CC);
                    if let Some(s) = prop_string(&props, PR_MESSAGE_CLASS) {
                        msg.message_class = Some(s);
                    }
                    if msg.date_sent_unix.is_none() {
                        msg.date_sent_unix = prop_time(&props, PR_CLIENT_SUBMIT_TIME);
                    }
                }
            }
            (LVL_ATTACHMENT, ATT_ATTACH_REND_DATA) => {
                finish_attachment(&mut msg, &mut current);
                let mut att = TnefAttachment::default();
                if value.len() >= 2 {
                    let attach_type = u16::from_le_bytes([value[0], value[1]]);
                    // 1 = file, 2 = OLE object.
                    att.embedded = attach_type == 2;
                }
                current = Some(att);
            }
            (LVL_ATTACHMENT, ATT_ATTACH_TITLE)
            | (LVL_ATTACHMENT, ATT_ATTACH_TRANSPORT_FILENAME) => {
                let att = current.get_or_insert_with(TnefAttachment::default);
                let name = decode_string8(value).trim().to_string();
                if !name.is_empty() && (attr_id == ATT_ATTACH_TITLE || att.filename.is_empty()) {
                    att.filename = name;
                }
            }
            (LVL_ATTACHMENT, ATT_ATTACH_CREATE_DATE) => {
                let att = current.get_or_insert_with(TnefAttachment::default);
                att.created_unix = tnef_date(value);
            }
            (LVL_ATTACHMENT, ATT_ATTACH_MODIFY_DATE) => {
                let att = current.get_or_insert_with(TnefAttachment::default);
                att.modified_unix = tnef_date(value);
            }
            (LVL_ATTACHMENT, ATT_ATTACH_DATA) => {
                let att = current.get_or_insert_with(TnefAttachment::default);
                att.declared_size = value.len() as u64;
                if value.len() > MAX_TNEF_ATTACHMENT_BYTES
                    || total_attachment_bytes + value.len() > MAX_TNEF_TOTAL_ATTACHMENT_BYTES
                {
                    msg.warnings.push(format!(
                        "attachment {} exceeds the stored-size cap; metadata only",
                        if att.filename.is_empty() {
                            "(unnamed)"
                        } else {
                            &att.filename
                        }
                    ));
                } else {
                    total_attachment_bytes += value.len();
                    att.data = value.to_vec();
                }
            }
            (LVL_ATTACHMENT, ATT_ATTACH_METAFILE) => {
                let att = current.get_or_insert_with(TnefAttachment::default);
                att.embedded = true;
                msg.warnings
                    .push("OLE metafile attachment named but not decoded or executed".into());
            }
            (LVL_ATTACHMENT, ATT_ATTACHMENT) => {
                let props = parse_mapi_props(value, &mut msg.warnings);
                let att = current.get_or_insert_with(TnefAttachment::default);
                if let Some(name) = prop_string(&props, PR_ATTACH_LONG_FILENAME)
                    .or_else(|| prop_string(&props, PR_ATTACH_FILENAME))
                {
                    att.filename = name;
                } else if att.filename.is_empty() {
                    if let Some(ext) = prop_string(&props, PR_ATTACH_EXTENSION) {
                        att.filename = format!("attachment{ext}");
                    }
                }
                if let Some(mime) = prop_string(&props, PR_ATTACH_MIME_TAG) {
                    att.content_type = mime.to_ascii_lowercase();
                }
                att.content_id = prop_string(&props, PR_ATTACH_CONTENT_ID)
                    .map(|s| s.trim_matches(['<', '>']).to_string());
                if let Some(flags) = prop_long(&props, PR_ATTACH_FLAGS) {
                    // ATT_MHTML_REF (2) / hidden-in-html markers.
                    att.hidden = flags & 0x2 != 0;
                }
                if let Some(method) = prop_long(&props, PR_ATTACH_METHOD) {
                    // 5 = embedded message, 6 = OLE storage.
                    if method == 5 || method == 6 {
                        att.embedded = true;
                    }
                }
                if att.created_unix.is_none() {
                    att.created_unix = prop_time(&props, PR_CREATION_TIME);
                }
                if att.modified_unix.is_none() {
                    att.modified_unix = prop_time(&props, PR_LAST_MODIFICATION_TIME);
                }
                if att.data.is_empty() {
                    if let Some(data) = prop_binary(&props, PR_ATTACH_DATA) {
                        att.declared_size = data.len() as u64;
                        if data.len() <= MAX_TNEF_ATTACHMENT_BYTES
                            && total_attachment_bytes + data.len()
                                <= MAX_TNEF_TOTAL_ATTACHMENT_BYTES
                        {
                            total_attachment_bytes += data.len();
                            att.data = data.to_vec();
                        }
                    }
                }
                if att.declared_size == 0 {
                    if let Some(size) = prop_long(&props, PR_ATTACH_SIZE) {
                        if size > 0 {
                            att.declared_size = size as u64;
                        }
                    }
                }
            }
            _ => {
                // Unknown attribute: skipped by length, which
                // is exactly what the format intends.
            }
        }
    }
    finish_attachment(&mut msg, &mut current);
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(level: u8, id: u32, value: &[u8]) -> Vec<u8> {
        let mut out = vec![level];
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        let checksum = value.iter().fold(0u32, |a, b| a + *b as u32) & 0xffff;
        out.extend_from_slice(&(checksum as u16).to_le_bytes());
        out
    }

    fn mapi_string(id: u16, text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(((id as u32) << 16) | 0x001f).to_le_bytes());
        let bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut with_nul = bytes.clone();
        with_nul.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(with_nul.len() as u32).to_le_bytes());
        out.extend_from_slice(&with_nul);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn mapi_binary(id: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(((id as u32) << 16) | 0x0102).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        while (out.len() - 12) % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn mapi_block(props: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = (props.len() as u32).to_le_bytes().to_vec();
        for p in props {
            out.extend_from_slice(&p);
        }
        out
    }

    /// Literal-only LZFu compressor for fixtures.
    fn compress_rtf_literal(raw: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for chunk in raw.chunks(8) {
            body.push(0u8); // all literals
            body.extend_from_slice(chunk);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&((body.len() + 12) as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&0x414c_454du32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn sample_tnef() -> Vec<u8> {
        let mut out = TNEF_SIGNATURE.to_le_bytes().to_vec();
        out.extend_from_slice(&0x1234u16.to_le_bytes());
        out.extend_from_slice(&attr(LVL_MESSAGE, ATT_TNEF_VERSION, b"1.0.0.0\0"));
        out.extend_from_slice(&attr(LVL_MESSAGE, ATT_SUBJECT, b"Quarterly plan\0"));
        let rtf = "{\\rtf1\\ansi Hello \\b team\\b0,\\par see attached.\\par}";
        let props = mapi_block(vec![
            mapi_string(PR_SENDER_NAME, "Ada Lovelace"),
            mapi_string(PR_SENDER_EMAIL, "ada@example.com"),
            mapi_binary(PR_RTF_COMPRESSED, &compress_rtf_literal(rtf.as_bytes())),
        ]);
        out.extend_from_slice(&attr(LVL_MESSAGE, ATT_MAPI_PROPS, &props));
        // Attachment 1: rend data + title + data + MAPI props.
        out.extend_from_slice(&attr(
            LVL_ATTACHMENT,
            ATT_ATTACH_REND_DATA,
            &[1, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ));
        out.extend_from_slice(&attr(LVL_ATTACHMENT, ATT_ATTACH_TITLE, b"plan.txt\0"));
        out.extend_from_slice(&attr(LVL_ATTACHMENT, ATT_ATTACH_DATA, b"plan bytes"));
        let att_props = mapi_block(vec![
            mapi_string(PR_ATTACH_LONG_FILENAME, "Quarterly plan.txt"),
            mapi_string(PR_ATTACH_MIME_TAG, "text/plain"),
        ]);
        out.extend_from_slice(&attr(LVL_ATTACHMENT, ATT_ATTACHMENT, &att_props));
        // Attachment 2: OLE, named only.
        out.extend_from_slice(&attr(
            LVL_ATTACHMENT,
            ATT_ATTACH_REND_DATA,
            &[2, 0, 0, 0, 0, 0, 0, 0],
        ));
        out.extend_from_slice(&attr(LVL_ATTACHMENT, ATT_ATTACH_TITLE, b"ole.bin\0"));
        out
    }

    #[test]
    fn decodes_subject_sender_rtf_and_attachments() {
        let msg = decode_tnef(&sample_tnef()).unwrap();
        assert_eq!(msg.subject.as_deref(), Some("Quarterly plan"));
        assert_eq!(msg.sender_name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(msg.sender_email.as_deref(), Some("ada@example.com"));
        assert!(msg.body_rtf.as_deref().unwrap().contains("\\rtf1"));
        assert_eq!(msg.body_text.as_deref(), Some("Hello team,\nsee attached."));
        assert_eq!(msg.attachments.len(), 2);
        assert_eq!(msg.attachments[0].filename, "Quarterly plan.txt");
        assert_eq!(msg.attachments[0].content_type, "text/plain");
        assert_eq!(msg.attachments[0].data, b"plan bytes");
        assert!(msg.attachments[1].embedded);
        assert!(msg.summary().contains("2 attachment(s)"));
    }

    #[test]
    fn rtf_reference_and_end_marker() {
        // Reference into the initial dictionary: offset 0,
        // length 6 ("{\\rtf1") then end marker at write pos.
        let raw_len = 6usize;
        let mut body = vec![0b11u8]; // two references
        body.extend_from_slice(&[0x00, 0x04]); // offset 0, len 4+2=6
        let write = 207 + 6;
        body.push((write >> 4) as u8);
        body.push(((write & 0xf) << 4) as u8);
        let mut data = Vec::new();
        data.extend_from_slice(&((body.len() + 12) as u32).to_le_bytes());
        data.extend_from_slice(&(raw_len as u32).to_le_bytes());
        data.extend_from_slice(&0x414c_454du32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&body);
        assert_eq!(decompress_rtf(&data).unwrap(), b"{\\rtf1".to_vec());
        // Uncompressed form.
        let mut data = Vec::new();
        data.extend_from_slice(&17u32.to_le_bytes());
        data.extend_from_slice(&5u32.to_le_bytes());
        data.extend_from_slice(&0x414c_454eu32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(b"hello");
        assert_eq!(decompress_rtf(&data).unwrap(), b"hello".to_vec());
    }

    #[test]
    fn rtf_to_text_destinations_and_unicode() {
        let rtf = "{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}{\\colortbl;\\red0\\green0\\blue0;}Caf\\'e9 \\u8212? done\\par Next\\tab line \\{ok\\}}";
        assert_eq!(rtf_to_text(rtf), "Café — done\nNext\tline {ok}");
    }

    #[test]
    fn checksum_mismatch_skips_attribute_with_warning() {
        let mut data = sample_tnef();
        // Corrupt one subject byte (after header 6 + version
        // attr). Find "Quarterly" and flip a byte.
        let pos = data.windows(9).position(|w| w == b"Quarterly").unwrap();
        data[pos] = b'X';
        let msg = decode_tnef(&data).unwrap();
        assert!(msg.subject.is_none());
        assert!(msg.warnings.iter().any(|w| w.contains("checksum")));
        assert_eq!(msg.attachments.len(), 2);
    }

    #[test]
    fn truncations_and_mutations_never_panic() {
        let sample = sample_tnef();
        for end in 0..sample.len() {
            let _ = decode_tnef(&sample[..end]);
        }
        for i in (0..sample.len()).step_by(3) {
            for flip in [0x00u8, 0xff, 0x80] {
                let mut mutated = sample.clone();
                mutated[i] = flip;
                let _ = decode_tnef(&mutated);
            }
        }
        assert!(decode_tnef(b"not tnef at all").is_err());
        assert!(!is_tnef(b"short"));
    }

    // ---- #760 mutation sweep -------------------------------------

    /// Deterministic in-test PRNG (xorshift64*); no clock, no deps.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const TNEF_HEADER_LEN: usize = 6;
    // level u8 + id u32 + len u32.
    const ATTR_HEADER_LEN: usize = 9;

    /// Split a well-formed stream into (level, id, value) so a
    /// mutation can be applied *inside* a value and re-wrapped
    /// with a valid checksum; raw byte-flips mostly die at the
    /// checksum and never reach the MAPI / RTF parsers.
    fn split_attrs(stream: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = TNEF_HEADER_LEN;
        while pos < stream.len() {
            let level = stream[pos];
            let id = u32::from_le_bytes(stream[pos + 1..pos + 5].try_into().unwrap());
            let len = u32::from_le_bytes(stream[pos + 5..pos + 9].try_into().unwrap()) as usize;
            let start = pos + ATTR_HEADER_LEN;
            out.push((level, id, stream[start..start + len].to_vec()));
            pos = start + len + 2;
        }
        out
    }

    fn join_attrs(attrs: &[(u8, u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = TNEF_SIGNATURE.to_le_bytes().to_vec();
        out.extend_from_slice(&0x1234u16.to_le_bytes());
        for (level, id, value) in attrs {
            out.extend_from_slice(&attr(*level, *id, value));
        }
        out
    }

    fn mapi_long(id: u16, value: i32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(((id as u32) << 16) | 0x0003).to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out
    }

    fn sample_rtf_compressed() -> Vec<u8> {
        compress_rtf_literal(b"{\\rtf1\\ansi Hello \\b team\\b0,\\par see attached.\\par}")
    }

    fn rtf_header(raw_size: u32, kind: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((body.len() + 12) as u32).to_le_bytes());
        out.extend_from_slice(&raw_size.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn fixture_round_trips_through_split_and_join() {
        let sample = sample_tnef();
        assert_eq!(join_attrs(&split_attrs(&sample)), sample);
    }

    #[test]
    fn seeded_raw_byte_flips_never_panic() {
        let sample = sample_tnef();
        let mut rng = Rng(0x0760_7e1f_0000_0001);
        for _ in 0..2_000 {
            let mut mutated = sample.clone();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(mutated.len());
                mutated[i] ^= 1 << rng.below(8);
            }
            let _ = decode_tnef(&mutated);
        }
    }

    #[test]
    fn checksum_valid_value_mutations_never_panic() {
        // Flip bytes inside each attribute value and re-wrap
        // with a correct checksum, so the mutation reaches the
        // MAPI property parser, the RTF decompressor and the
        // RTF-to-text reducer instead of the checksum gate.
        let attrs = split_attrs(&sample_tnef());
        let mut rng = Rng(0x0760_ba5e_0000_0002);
        let mut reached_mapi_warning = false;
        for _ in 0..3_000 {
            let mut mutated = attrs.clone();
            let which = rng.below(mutated.len());
            let value = &mut mutated[which].2;
            if value.is_empty() {
                continue;
            }
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(value.len());
                value[i] = match rng.below(3) {
                    0 => value[i] ^ (1 << rng.below(8)),
                    1 => 0xff,
                    _ => rng.next() as u8,
                };
            }
            let msg = decode_tnef(&join_attrs(&mutated))
                .expect("a well-framed TNEF stream decodes with warnings, not an error");
            assert!(!msg.warnings.iter().any(|w| w.contains("checksum")));
            assert!(msg.attachments.len() <= MAX_TNEF_ATTACHMENTS);
            if let Some(rtf) = &msg.body_rtf {
                assert!(rtf.len() <= MAX_RTF_BYTES);
            }
            reached_mapi_warning |= msg
                .warnings
                .iter()
                .any(|w| w.contains("MAPI") || w.contains("RTF"));
        }
        assert!(
            reached_mapi_warning,
            "sweep never reached the inner parsers"
        );
    }

    #[test]
    fn checksum_valid_value_truncations_never_panic() {
        // Every prefix of every attribute value, re-wrapped with
        // a valid length and checksum.
        let attrs = split_attrs(&sample_tnef());
        for which in 0..attrs.len() {
            for end in 0..attrs[which].2.len() {
                let mut mutated = attrs.clone();
                mutated[which].2.truncate(end);
                let _ = decode_tnef(&join_attrs(&mutated)).expect("well-framed stream must decode");
            }
        }
    }

    #[test]
    fn compressed_rtf_prefixes_are_errors_and_flips_never_panic() {
        let full = sample_rtf_compressed();
        assert!(decompress_rtf(&full).is_ok());
        for end in 0..full.len() {
            assert!(
                decompress_rtf(&full[..end]).is_err(),
                "truncated compressed RTF ({end} of {} bytes) was accepted",
                full.len()
            );
        }
        let mut rng = Rng(0x0760_0c0d_0000_0003);
        for _ in 0..2_000 {
            let mut mutated = full.clone();
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(mutated.len());
                mutated[i] ^= 1 << rng.below(8);
            }
            let declared = u32::from_le_bytes(mutated[4..8].try_into().unwrap()) as usize;
            if let Ok(out) = decompress_rtf(&mutated) {
                assert!(out.len() <= declared);
                assert!(out.len() <= MAX_RTF_BYTES);
                let _ = rtf_to_text(&String::from_utf8_lossy(&out));
            }
        }
    }

    #[test]
    fn rtf_to_text_never_splits_a_utf8_char() {
        // A control symbol or `\'x` escape directly before a
        // multi-byte char must not leave the cursor inside it.
        for rtf in [
            "{\\rtf1 a\\\u{e9}b}",
            "{\\rtf1 \\'a\u{e9}b}",
            "{\\rtf1 \\'\u{20ac}}",
            "\\\u{1f980}",
            "\\'",
            "\\",
        ] {
            let _ = rtf_to_text(rtf);
        }
        // Reached from hostile TNEF: lossy-decoded RTF bytes.
        let rtf = "{\\rtf1\\ansi \\\u{e9}t\u{e9}\\'4\u{e9}}";
        let props = mapi_block(vec![mapi_binary(
            PR_RTF_COMPRESSED,
            &compress_rtf_literal(rtf.as_bytes()),
        )]);
        let mut stream = TNEF_SIGNATURE.to_le_bytes().to_vec();
        stream.extend_from_slice(&0u16.to_le_bytes());
        stream.extend_from_slice(&attr(LVL_MESSAGE, ATT_MAPI_PROPS, &props));
        let msg = decode_tnef(&stream).unwrap();
        assert_eq!(msg.body_rtf.as_deref(), Some(rtf));
        assert!(msg.body_text.is_some());
    }

    /// A stream of back-references, each copying the maximum
    /// 17 bytes from a dictionary position that is never the
    /// write cursor (so it is never read as the end marker).
    fn rtf_reference_bomb(raw_size: u32, references: usize) -> Vec<u8> {
        const INIT_DICT_LEN: usize = 207;
        const MAX_REF_LEN: usize = 17;
        let mut body = Vec::new();
        let mut write = INIT_DICT_LEN;
        for n in 0..references {
            if n % 8 == 0 {
                body.push(0xff);
            }
            let offset = (write + 2048) & 4095;
            body.push((offset >> 4) as u8);
            body.push((((offset & 0xf) << 4) | (MAX_REF_LEN - 2)) as u8);
            write = (write + MAX_REF_LEN) & 4095;
        }
        rtf_header(raw_size, 0x414c_454d, &body)
    }

    #[test]
    fn rtf_expansion_bomb_output_is_capped() {
        // Declared size above the cap is refused before any
        // decompression or allocation, for both stream kinds.
        let over = (MAX_RTF_BYTES + 1) as u32;
        let err = decompress_rtf(&rtf_reference_bomb(over, 8)).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
        let err = decompress_rtf(&rtf_header(over, 0x414c_454e, b"x")).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
        assert!(decompress_rtf(&rtf_header(u32::MAX, 0x414c_454d, &[])).is_err());

        // A stream that would expand to ~1.1 MiB stops exactly at
        // a small declared size.
        let bomb = rtf_reference_bomb(4096, 65_536);
        let out = decompress_rtf(&bomb).unwrap();
        assert_eq!(out.len(), 4096);

        // At the cap itself the output is exactly the cap and
        // never one byte more, even with input left over.
        let refs = MAX_RTF_BYTES / 17 + 64;
        let out = decompress_rtf(&rtf_reference_bomb(MAX_RTF_BYTES as u32, refs)).unwrap();
        assert_eq!(out.len(), MAX_RTF_BYTES);

        // Through decode_tnef the refused bomb is a named
        // warning and no RTF body is kept.
        let props = mapi_block(vec![mapi_binary(
            PR_RTF_COMPRESSED,
            &rtf_reference_bomb(over, 8),
        )]);
        let mut stream = TNEF_SIGNATURE.to_le_bytes().to_vec();
        stream.extend_from_slice(&0u16.to_le_bytes());
        stream.extend_from_slice(&attr(LVL_MESSAGE, ATT_MAPI_PROPS, &props));
        let msg = decode_tnef(&stream).unwrap();
        assert!(msg.body_rtf.is_none());
        assert!(msg
            .warnings
            .iter()
            .any(|w| w.contains("RTF body not recovered") && w.contains("size cap")));
    }

    fn attachment_stream(tail: &[u8]) -> Vec<u8> {
        let mut out = TNEF_SIGNATURE.to_le_bytes().to_vec();
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&attr(
            LVL_ATTACHMENT,
            ATT_ATTACH_REND_DATA,
            &[1, 0, 0, 0, 0, 0, 0, 0],
        ));
        out.extend_from_slice(&attr(LVL_ATTACHMENT, ATT_ATTACH_TITLE, b"liar.bin\0"));
        out.extend_from_slice(tail);
        out
    }

    fn lying_attr_header(id: u32, claimed_len: u32, carried: &[u8]) -> Vec<u8> {
        let mut out = vec![LVL_ATTACHMENT];
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&claimed_len.to_le_bytes());
        out.extend_from_slice(carried);
        out
    }

    #[test]
    fn attachment_data_length_longer_than_stream_is_refused() {
        for claimed in [11u32, 4096, MAX_TNEF_BYTES as u32] {
            let stream =
                attachment_stream(&lying_attr_header(ATT_ATTACH_DATA, claimed, b"ten bytes!"));
            let msg = decode_tnef(&stream).unwrap();
            assert!(
                msg.warnings
                    .iter()
                    .any(|w| w.contains("truncated TNEF attribute value")),
                "{claimed}: {:?}",
                msg.warnings
            );
            assert_eq!(msg.attachments.len(), 1);
            assert!(msg.attachments[0].data.is_empty());
            assert_eq!(msg.attachments[0].declared_size, 0);
        }
        let stream = attachment_stream(&lying_attr_header(ATT_ATTACH_DATA, u32::MAX, b"x"));
        let msg = decode_tnef(&stream).unwrap();
        assert!(msg.warnings.iter().any(|w| w.contains("size cap")));
        assert!(msg.attachments[0].data.is_empty());
    }

    #[test]
    fn mapi_attach_data_length_lies_are_refused() {
        for claimed in [13u32, 4096, u32::MAX] {
            let mut prop = Vec::new();
            prop.extend_from_slice(&(((PR_ATTACH_DATA as u32) << 16) | 0x0102).to_le_bytes());
            prop.extend_from_slice(&1u32.to_le_bytes());
            prop.extend_from_slice(&claimed.to_le_bytes());
            prop.extend_from_slice(b"ten bytes!\0\0");
            let block = mapi_block(vec![prop]);
            let stream = attachment_stream(&attr(LVL_ATTACHMENT, ATT_ATTACHMENT, &block));
            let msg = decode_tnef(&stream).unwrap();
            assert!(
                msg.warnings
                    .iter()
                    .any(|w| w.contains("truncated") || w.contains("size cap")),
                "{claimed}: {:?}",
                msg.warnings
            );
            assert!(msg.attachments[0].data.is_empty());
            assert_eq!(msg.attachments[0].declared_size, 0);
        }
    }

    #[test]
    fn declared_attach_size_never_overrides_carried_length() {
        let data = attr(LVL_ATTACHMENT, ATT_ATTACH_DATA, b"ten bytes!");
        let props = attr(
            LVL_ATTACHMENT,
            ATT_ATTACHMENT,
            &mapi_block(vec![mapi_long(PR_ATTACH_SIZE, 1 << 30)]),
        );
        for tail in [[data.clone(), props.clone()], [props.clone(), data.clone()]] {
            let msg = decode_tnef(&attachment_stream(&tail.concat())).unwrap();
            assert_eq!(msg.attachments.len(), 1);
            assert_eq!(msg.attachments[0].data, b"ten bytes!");
            assert_eq!(msg.attachments[0].declared_size, 10);
        }
        // Negative sizes are never surfaced as a huge u64.
        let props = attr(
            LVL_ATTACHMENT,
            ATT_ATTACHMENT,
            &mapi_block(vec![mapi_long(PR_ATTACH_SIZE, -1)]),
        );
        let msg = decode_tnef(&attachment_stream(&props)).unwrap();
        assert_eq!(msg.attachments[0].declared_size, 0);
    }
}
