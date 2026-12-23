//! Linearized ("Fast Web View") dictionary validation
//! (ISO 32000 Annex F).
//!
//! A linearized file puts a linearization parameter dictionary
//! in its first indirect object (entirely within the first
//! 1024 bytes), followed immediately by the first-page
//! cross-reference section — a single subsection with no free
//! entries — the hint stream and the first page's objects;
//! the main cross-reference section (single subsection from
//! object 0, remaining objects only) sits at the end.
//! `startxref` points at the *first-page* section, its
//! trailer `/Prev` points at the main section, and `/T` is
//! the offset of the main table's first entry. Nothing in the
//! dictionary is needed to *read* the document — the xref
//! chain already merges both sections — but a stale or wrong
//! dictionary is exactly what breaks byte-range ("fast web
//! view") readers, and an incrementally updated linearized
//! file keeps the old dictionary while `/L` and `/T` no longer
//! describe the file. So the dictionary is validated and every
//! inconsistency is reported as an honest warning; warnings
//! never block opening, because the document itself may be
//! perfectly readable through the normal xref chain.
//!
//! Checked here: the dictionary really is the first object,
//! `/Linearized` version, `/L` against the actual file length,
//! `/H` hint-stream bounds (primary pair, plus the overflow
//! pair when present) and that it points at a stream object
//! carrying `/S`, `/O`/`/E`/`/N`/`/T` presence and bounds,
//! `/T` locating the main section's first entry, `startxref`
//! pointing at the first-page section, that section
//! immediately following the dictionary with the Annex F
//! single-subsection/no-free-entries shape, and its trailer
//! `/Prev` pointing at the main section. The scan layer
//! additionally cross-checks `/O` and `/N` against the
//! resolved page tree (see
//! [`Linearization::cross_check_pages`]) and reads either
//! section directly when the xref chain never reaches it.
//!
//! Hint-stream *contents* are decoded too: the primary hint
//! stream (FlateDecode or plain) with any overflow hint
//! stream appended seamlessly, per Annex F.4 — the page
//! offset hint table at the start of the combined stream and
//! the shared object hint table at the hint dictionary's
//! `/S` offset, both bit-packed most-significant-bit first
//! with each column byte-aligned. Stored locations are
//! logical offsets computed as if the primary hint stream
//! object were absent; they are adjusted back to physical
//! file offsets (a raw offset at or past `/H`'s offset gains
//! `/H`'s length) and cross-validated against the actual
//! cross-reference entries and object headers: page and
//! shared-group offsets must land on the objects Annex F
//! numbering predicts and lengths must stay inside the file.
//! Contents offset/length hints and shared-reference ids are
//! decoded but not cross-checked: qpdf (12.4) writes
//! placeholder Contents lengths and first-page shared
//! references whose ids exceed its own group count, so
//! warning on them would flag every qpdf-linearized file.
//! All-zero (placeholder) hint tables, truncated or corrupt
//! tables, and mismatches are named warnings; hint errors
//! never block opening, and every count/width is capped
//! before allocation so a hostile table cannot force
//! unbounded work.
//!
//! Honest scope: the optional generic hint tables (outline
//! `/O`, thumbnail `/T`, and friends in the hint dictionary)
//! are bounds-checked and reported by offset only, not
//! decoded — Annex F gives them no entry count to decode
//! against. An encrypted file's hint stream is ciphertext,
//! so its contents are skipped (the dictionary itself is
//! still validated on the original bytes). Cross-validation
//! against xref entries covers classic tables; when a
//! section is an xref stream the object-header checks still
//! run but the entry comparison is skipped.

/// A linearization parameter dictionary and everything found
/// wrong with it. `None` from [`validate_linearized`] means
/// the file does not claim to be linearized at all.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Linearization {
    /// Object number of the linearization dictionary.
    pub dict_object: u32,
    /// `/Linearized` version token (spec defines `1.0`).
    pub version: Option<String>,
    /// `/L`: declared file length in bytes.
    pub file_length: Option<usize>,
    /// `/H[0]`: byte offset of the primary hint stream object.
    pub hint_offset: Option<usize>,
    /// `/H[1]`: declared primary hint stream length in bytes
    /// (the whole stream object, per Annex F).
    pub hint_length: Option<usize>,
    /// `/H[2]`: byte offset of the overflow hint stream
    /// object, when `/H` carries a second pair.
    pub overflow_hint_offset: Option<usize>,
    /// `/H[3]`: declared overflow hint stream length.
    pub overflow_hint_length: Option<usize>,
    /// Decoded hint tables, when the hint stream could be
    /// read. `None` when there is no usable hint stream, the
    /// tables are placeholder/corrupt (see `warnings`), or
    /// the file is encrypted.
    pub hints: Option<HintTables>,
    /// `/O`: object number of the first page's page dictionary.
    pub first_page_object: Option<u32>,
    /// `/E`: byte offset of the end of the first-page section.
    pub first_page_end: Option<usize>,
    /// `/N`: declared number of pages.
    pub page_count: Option<usize>,
    /// `/T`: byte offset of the first entry of the main
    /// cross-reference table (or of the main cross-reference
    /// stream object), as declared.
    pub main_xref_offset: Option<usize>,
    /// Byte offset of the main cross-reference section itself
    /// (its `xref` keyword or stream object), derived from
    /// `/T`, when `/T` actually locates one.
    pub main_section_offset: Option<usize>,
    /// Byte offset of the first-page cross-reference section
    /// (immediately after the linearization dictionary), when
    /// one is actually there.
    pub first_xref_offset: Option<usize>,
    /// Every inconsistency found, in check order. Empty means
    /// the dictionary accurately describes this file.
    pub warnings: Vec<String>,
}

/// Decoded Annex F hint tables. All offsets are physical
/// file offsets (the logical stored values already adjusted
/// for the primary hint stream object's presence).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HintTables {
    /// Page offset hint table, when it decoded.
    pub page_offset: Option<PageOffsetHintTable>,
    /// Shared object hint table, when it decoded.
    pub shared_object: Option<SharedObjectHintTable>,
    /// `/S` from the hint stream dictionary: byte offset of
    /// the shared object table within the combined
    /// (primary + overflow) hint stream.
    pub shared_table_offset: Option<usize>,
    /// `/O` from the hint stream dictionary: offset of the
    /// outline (generic) hint table, bounds-checked only.
    pub outline_table_offset: Option<usize>,
    /// `/T` from the hint stream dictionary: offset of the
    /// thumbnail hint table, bounds-checked only.
    pub thumbnail_table_offset: Option<usize>,
    /// Length of the combined decoded hint stream
    /// (primary + overflow).
    pub decoded_len: usize,
    /// Whether an overflow hint stream was appended.
    pub overflow: bool,
}

/// Annex F page offset hint table (Table F.3/F.4).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PageOffsetHintTable {
    /// Denominator dividing each page's Contents into the
    /// fractions shared-reference numerators name.
    pub shared_denominator: usize,
    /// One entry per page, in display order.
    pub pages: Vec<PageHint>,
    /// Bytes the table occupies in the combined stream
    /// (header + byte-aligned columns).
    pub byte_len: usize,
}

/// One page's hint entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PageHint {
    /// Object number of the page's first object under Annex
    /// F numbering (first page: `/O`; second page: 1; later
    /// pages accumulate object counts), when derivable.
    pub first_object: Option<u32>,
    /// Physical byte offset of the page's first object.
    pub offset: usize,
    /// Number of (non-shared) objects in the page section.
    pub object_count: usize,
    /// Length of the page section in bytes.
    pub length: usize,
    /// Offset of the page's Contents object relative to the
    /// page section start.
    pub content_offset: usize,
    /// Length of the Contents object in bytes, overhead
    /// included.
    pub content_length: usize,
    /// Shared object groups this page references (always
    /// empty for the first page in a valid table).
    pub shared: Vec<SharedReference>,
}

/// A page's reference to a shared object group.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SharedReference {
    /// Index into the shared object hint table's groups.
    pub id: usize,
    /// Numerator of the Contents fraction where the group
    /// is first referenced (denominator on the table).
    pub numerator: usize,
}

/// Annex F shared object hint table (Table F.5/F.6).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SharedObjectHintTable {
    /// Object number of the first object in the shared
    /// objects section (part 8).
    pub first_shared_object: u32,
    /// Physical byte offset of that object.
    pub first_shared_offset: usize,
    /// Entries describing the first page's objects.
    pub first_page_entries: usize,
    /// Entries describing the shared objects section
    /// (total minus first-page entries).
    pub section_entries: usize,
    /// Total entries in the table (header item 4).
    pub total_entries: usize,
    /// All groups: first-page groups, then section groups.
    pub groups: Vec<SharedGroupHint>,
    /// Bytes the table occupies in the combined stream.
    pub byte_len: usize,
}

/// One shared object group: adjacent objects of which only
/// the first is referenced from outside the group.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SharedGroupHint {
    /// Object number of the group's first object, when
    /// derivable from Annex F numbering.
    pub first_object: Option<u32>,
    /// Physical byte offset of the group's first object.
    pub offset: usize,
    /// Objects in the group.
    pub object_count: usize,
    /// Length of the group in bytes.
    pub length: usize,
    /// Whether the entry carried a 16-byte signature.
    pub signature_present: bool,
    /// True for groups co-located with the first page.
    pub first_page: bool,
}

impl Linearization {
    pub fn is_clean(&self) -> bool {
        self.warnings.is_empty()
    }

    /// Cross-check `/O` and `/N` against the resolved page
    /// tree (page object numbers in display order). Called by
    /// the scan/document layers once pages are known; a no-op
    /// when no pages resolved, since the scan error already
    /// covers that failure.
    pub(crate) fn cross_check_pages(&mut self, page_objects: &[u32]) {
        if page_objects.is_empty() {
            return;
        }
        if let Some(o) = self.first_page_object {
            if o != page_objects[0] {
                self.warnings.push(format!(
                    "linearization /O names object {o} as the first page, \
                     but the page tree's first page is object {}",
                    page_objects[0]
                ));
            }
        }
        if let Some(n) = self.page_count {
            if n != page_objects.len() {
                self.warnings.push(format!(
                    "linearization /N declares {n} page(s), \
                     but the page tree has {}",
                    page_objects.len()
                ));
            }
        }
    }
}

/// True when two `[offset length]` byte ranges share a byte
/// (empty ranges overlap nothing).
fn ranges_overlap(a_offset: usize, a_length: usize, b_offset: usize, b_length: usize) -> bool {
    a_length > 0
        && b_length > 0
        && a_offset < b_offset.saturating_add(b_length)
        && b_offset < a_offset.saturating_add(a_length)
}

/// Validate the linearization dictionary of `data`, when the
/// file claims to be linearized (its first indirect object
/// carries `/Linearized`). A `/Linearized` key in any later
/// object is not a linearization claim and returns `None`.
pub fn validate_linearized(data: &[u8]) -> Option<Linearization> {
    let (dict_object, dict, dict_end) = first_object_dict(data)?;
    find_key(&dict, "/Linearized")?;
    let mut lin = Linearization {
        dict_object,
        ..Linearization::default()
    };
    let mut warn = |msg: String| lin.warnings.push(msg);

    // /Linearized version.
    lin.version = dict_value_token(&dict, "Linearized");
    match lin.version.as_deref() {
        // qpdf writes the integer form `/Linearized 1`.
        Some("1.0" | "1") => {}
        Some(other) => warn(format!(
            "linearization version is {other}, the spec defines 1.0"
        )),
        None => warn("linearization dictionary has no /Linearized version".into()),
    }

    // /L against the actual length. A mismatch is the classic
    // stale-after-incremental-update (or truncated) signature.
    lin.file_length = dict_number(&dict, "L");
    match lin.file_length {
        Some(l) if l == data.len() => {}
        Some(l) => warn(format!(
            "linearization /L declares {l} bytes but the file is {} bytes \
             (stale after an incremental update, or truncated)",
            data.len()
        )),
        None => warn("linearization dictionary is missing /L (file length)".into()),
    }

    // /H [offset length] of the primary hint stream, plus an
    // optional second pair for the overflow hint stream.
    match dict_int_array(&dict, "H").as_deref() {
        Some([offset, length]) => {
            lin.hint_offset = Some(*offset);
            lin.hint_length = Some(*length);
        }
        Some([offset, length, overflow_offset, overflow_length]) => {
            lin.hint_offset = Some(*offset);
            lin.hint_length = Some(*length);
            lin.overflow_hint_offset = Some(*overflow_offset);
            lin.overflow_hint_length = Some(*overflow_length);
        }
        Some(other) => warn(format!(
            "linearization /H has {} entries; Annex F defines \
             an offset/length pair for the primary hint stream \
             and an optional pair for the overflow hint stream",
            other.len()
        )),
        None => warn("linearization dictionary is missing /H (hint stream)".into()),
    }
    for (name, offset, length) in [
        ("primary", lin.hint_offset, lin.hint_length),
        (
            "overflow",
            lin.overflow_hint_offset,
            lin.overflow_hint_length,
        ),
    ] {
        if let (Some(offset), Some(length)) = (offset, length) {
            if name == "overflow" && offset == 0 && length == 0 {
                warn(
                    "linearization /H overflow pair is [0 0]; omit it \
                     or name a real overflow hint stream (byte-range \
                     readers reject a zero pair)"
                        .into(),
                );
            } else if offset >= data.len() || offset.saturating_add(length) > data.len() {
                warn(format!(
                    "linearization /H {name} hint stream [{offset} {length}] \
                     is outside the {}-byte file",
                    data.len()
                ));
            } else if name == "primary" {
                match object_dict_at(data, offset) {
                    Some(hint_dict) if find_key(&hint_dict, "/S").is_some() => {}
                    Some(_) => warn(format!(
                        "linearization /H points at byte {offset}, whose \
                         dictionary has no /S hint-stream entry"
                    )),
                    None => warn(format!(
                        "linearization /H points at byte {offset}, \
                         which is not an indirect object"
                    )),
                }
            } else if object_dict_at(data, offset).is_none() {
                warn(format!(
                    "linearization /H overflow pair points at byte \
                     {offset}, which is not an indirect object"
                ));
            }
        }
    }

    // The overflow pair must name a distinct stream: one
    // overlapping the primary would append the primary hint
    // stream to itself and decode as if nothing were wrong.
    if let (Some(offset), Some(length), Some(overflow_offset), Some(overflow_length)) = (
        lin.hint_offset,
        lin.hint_length,
        lin.overflow_hint_offset,
        lin.overflow_hint_length,
    ) {
        if ranges_overlap(offset, length, overflow_offset, overflow_length) {
            warn(format!(
                "linearization /H overflow hint stream [{overflow_offset} \
                 {overflow_length}] overlaps the primary hint stream \
                 [{offset} {length}]"
            ));
        }
    }

    // /O first page object, /E end of first-page section,
    // /N page count, /T main cross-reference offset.
    lin.first_page_object = dict_number(&dict, "O").and_then(|n| u32::try_from(n).ok());
    match lin.first_page_object {
        Some(0) | None => {
            warn("linearization dictionary is missing a usable /O (first page object)".into());
            lin.first_page_object = None;
        }
        Some(_) => {}
    }
    lin.first_page_end = dict_number(&dict, "E");
    match lin.first_page_end {
        Some(e) if e == 0 || e > data.len() => warn(format!(
            "linearization /E {e} is outside the {}-byte file",
            data.len()
        )),
        Some(e) => {
            if let Some(h) = lin.hint_offset {
                if e <= h {
                    warn(format!(
                        "linearization /E {e} ends the first-page section \
                         at or before the hint stream at {h}"
                    ));
                }
            }
        }
        None => warn("linearization dictionary is missing /E (end of first-page section)".into()),
    }
    lin.page_count = dict_number(&dict, "N");
    match lin.page_count {
        Some(0) | None => {
            warn("linearization dictionary is missing a usable /N (page count)".into());
            lin.page_count = None;
        }
        Some(_) => {}
    }
    // Annex F: the dictionary lies entirely within the first
    // 1024 bytes, so a byte-range reader finds it in the
    // first fetch.
    if dict_end > 1024 {
        warn(format!(
            "linearization dictionary ends at byte {dict_end},              past the first 1024 bytes Annex F allows"
        ));
    }
    lin.main_xref_offset = dict_number(&dict, "T");
    match lin.main_xref_offset {
        Some(t) if t >= data.len() => warn(format!(
            "linearization /T {t} is outside the {}-byte file",
            data.len()
        )),
        Some(t) => {
            // /T is the offset of the main table's first entry
            // (or of the main xref stream object); derive the
            // section offset from it.
            lin.main_section_offset = main_section_offset(data, t);
            if lin.main_section_offset.is_none() {
                warn(format!(
                    "linearization /T {t} does not locate the first entry \
                     of a main cross-reference table or stream"
                ));
            } else if let Some(main) = lin.main_section_offset {
                if let Some((subsections, first_start, _)) = table_shape(data, main) {
                    if subsections != 1 || first_start != 0 {
                        warn(format!(
                            "main cross-reference table has {subsections} \
                             subsection(s) starting at object {first_start}; \
                             Annex F requires a single subsection from object 0"
                        ));
                    }
                }
            }
            if let Some(e) = lin.first_page_end {
                if e > t {
                    warn(format!(
                        "linearization /E {e} is past the main \
                         cross-reference section at /T {t}"
                    ));
                }
            }
        }
        None => warn("linearization dictionary is missing /T (main cross-reference offset)".into()),
    }

    // The first-page cross-reference section immediately
    // follows the linearization dictionary (Annex F.3): a
    // single subsection with no free entries, its trailer
    // /Prev pointing at the main section, and startxref
    // pointing at it.
    let mut pos = dict_end;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos < data.len() && points_at_xref(data, pos) {
        lin.first_xref_offset = Some(pos);
        if let Some((subsections, _, free)) = table_shape(data, pos) {
            if subsections != 1 || free > 0 {
                warn(format!(
                    "first-page cross-reference table has {subsections} \
                     subsection(s) and {free} free entr{}; Annex F \
                     requires a single subsection with no free entries",
                    if free == 1 { "y" } else { "ies" }
                ));
            }
        }
        if let (Some(prev), Some(main)) = (section_prev(data, pos), lin.main_section_offset) {
            if prev != main {
                warn(format!(
                    "first-page cross-reference trailer /Prev is {prev}, \
                     but the main section located by /T is at {main}"
                ));
            }
        }
        if let Some(startxref) = last_startxref(data) {
            if startxref != pos {
                warn(format!(
                    "startxref is {startxref} but the first-page \
                     cross-reference section is at {pos} (the file was \
                     incrementally updated after linearization, or \
                     startxref does not follow Annex F)"
                ));
            }
        }
    } else {
        warn(
            "no first-page cross-reference section immediately after \
             the linearization dictionary"
                .into(),
        );
    }
    // Hint-stream contents: decode and cross-validate last,
    // once both xref sections are located. Failures are
    // warnings on the dictionary, never a reason to refuse
    // the document.
    drop(warn);
    decode_and_validate_hints(data, &mut lin);
    Some(lin)
}

// ---------------------------------------------------------- hint tables

/// Caps so a hostile hint table cannot force unbounded
/// allocation or work. Real documents stay far below these;
/// a table claiming more is refused by name.
const MAX_HINT_PAGES: usize = 1_000_000;
const MAX_HINT_GROUPS: usize = 1_000_000;
const MAX_HINT_SHARED_REFS: usize = 4_000_000;
const MAX_HINT_DECODED: usize = 64 * 1024 * 1024;
/// Hint cross-validation warnings kept before summarizing;
/// a thoroughly stale table would otherwise flood the list.
const MAX_HINT_WARNINGS: usize = 20;

/// Bit reader over a hint table: fields are packed
/// most-significant-bit first without regard to byte
/// boundaries, each column starting byte-aligned.
struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, bit_pos: 0 }
    }

    fn get(&mut self, bits: usize) -> Result<u64, String> {
        if bits > 32 {
            return Err(format!("field width {bits} bits exceeds 32"));
        }
        if self.bit_pos.saturating_add(bits) > self.data.len().saturating_mul(8) {
            return Err(format!(
                "table is truncated (needs {} bits, {} available)",
                self.bit_pos.saturating_add(bits),
                self.data.len().saturating_mul(8)
            ));
        }
        let mut value = 0u64;
        for _ in 0..bits {
            let byte = self.data[self.bit_pos / 8];
            let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
            value = (value << 1) | u64::from(bit);
            self.bit_pos += 1;
        }
        Ok(value)
    }

    fn align_byte(&mut self) {
        self.bit_pos = self.bit_pos.div_ceil(8) * 8;
    }

    fn byte_len(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    /// One byte-aligned column of `count` fields.
    fn column(&mut self, count: usize, bits: usize) -> Result<Vec<u64>, String> {
        if bits > 32 {
            return Err(format!("column width {bits} bits exceeds 32"));
        }
        // Refuse before allocating when the column cannot
        // fit in the remaining stream.
        let needed = count
            .checked_mul(bits)
            .ok_or_else(|| "column size overflows".to_string())?;
        if self.bit_pos.saturating_add(needed) > self.data.len().saturating_mul(8) {
            return Err(format!(
                "table is truncated ({count} fields of {bits} bits \
                 do not fit in the {}-byte stream)",
                self.data.len()
            ));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.get(bits)?);
        }
        self.align_byte();
        Ok(out)
    }
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Adjust a logical hint offset to a physical file offset:
/// stored locations disregard the primary hint stream
/// object, so a raw offset at or past its start gains its
/// declared length.
fn adjust_offset(raw: usize, hint_offset: usize, hint_length: usize) -> usize {
    if raw >= hint_offset {
        raw.saturating_add(hint_length)
    } else {
        raw
    }
}

/// The decoded stream of the indirect object at `offset`:
/// (dictionary text, decoded bytes, offset just past
/// `endobj`). Strict filter handling reuses the scan layer,
/// so FlateDecode (with predictors) works and anything else
/// is named, never passed through raw.
fn hint_stream_bytes(data: &[u8], offset: usize) -> Result<(String, Vec<u8>, usize), String> {
    let (_, body_start) = parse_obj_header(
        data.get(offset..)
            .ok_or_else(|| format!("byte {offset} is outside the file"))?,
    )
    .ok_or_else(|| format!("byte {offset} is not an indirect object"))?;
    let body_at = offset + body_start;
    let body = &data[body_at..];
    let stream_rel =
        find_bytes(body, b"stream").ok_or_else(|| "hint object has no stream".to_string())?;
    // `endstream` contains `stream`; the opener is the first
    // occurrence not preceded by `end`.
    if stream_rel >= 3 && &body[stream_rel - 3..stream_rel] == b"end" {
        return Err("hint object has no stream".into());
    }
    let dict = latin1(&body[..stream_rel]);
    let mut start = body_at + stream_rel + "stream".len();
    if data.get(start) == Some(&b'\r') {
        start += 1;
    }
    if data.get(start) == Some(&b'\n') {
        start += 1;
    }
    // /Length as a direct integer; an indirect length
    // (`/Length 12 0 R`) falls back to the endstream marker.
    // dict_number is strict: an indirect `/Length 12 0 R` or a
    // fractional length yields None and the endstream marker
    // bounds the stream instead.
    let direct_length = dict_number(&dict, "Length").filter(|len| *len <= data.len());
    let (raw, stream_end) = match direct_length {
        Some(len) if start.saturating_add(len) <= data.len() => {
            (&data[start..start + len], start + len)
        }
        _ => {
            let end = find_bytes(&data[start..], b"endstream")
                .map(|rel| start + rel)
                .ok_or_else(|| "hint stream has no endstream".to_string())?;
            let mut slice = &data[start..end];
            while matches!(slice.last(), Some(b'\n' | b'\r')) {
                slice = &slice[..slice.len() - 1];
            }
            (slice, end)
        }
    };
    let decoded = crate::scan::decode_stream_strict(&dict, raw)
        .map_err(|e| format!("hint stream does not decode: {e}"))?;
    if decoded.len() > MAX_HINT_DECODED {
        return Err(format!(
            "decoded hint stream exceeds the {} MiB cap",
            MAX_HINT_DECODED / (1024 * 1024)
        ));
    }
    let object_end = find_bytes(&data[stream_end.min(data.len())..], b"endobj")
        .map(|rel| stream_end + rel + "endobj".len())
        .unwrap_or(stream_end);
    Ok((dict, decoded, object_end))
}

/// True when a trailer or xref-stream dictionary carries
/// `/Encrypt`: the hint stream is then ciphertext and its
/// contents are skipped rather than misreported as corrupt.
fn file_is_encrypted(data: &[u8], lin: &Linearization) -> bool {
    for section in [lin.first_xref_offset, lin.main_section_offset]
        .into_iter()
        .flatten()
    {
        if let Some(dict) = object_dict_at(data, section) {
            if crate::bake::trailer_dict_value(&dict, "Encrypt").is_some() {
                return true;
            }
        }
    }
    let mut from = 0;
    while let Some(rel) = find_bytes(&data[from..], b"trailer") {
        let at = from + rel + "trailer".len();
        let window = &data[at..data.len().min(at + 65_536)];
        let text = latin1(window);
        if let Some(dict_at) = text.find("<<") {
            if let Some((dict, _)) = extract_balanced_dict(&text[dict_at..]) {
                if crate::bake::trailer_dict_value(dict, "Encrypt").is_some() {
                    return true;
                }
            }
        }
        from = at;
    }
    false
}

/// Classic-table xref entries (object number -> byte offset)
/// from the two linearized sections, for cross-validating
/// hint offsets. Xref-stream sections contribute nothing;
/// the object-header checks still apply there.
fn xref_entry_map(data: &[u8], lin: &Linearization) -> std::collections::BTreeMap<u32, usize> {
    let mut map = std::collections::BTreeMap::new();
    for section in [lin.main_section_offset, lin.first_xref_offset]
        .into_iter()
        .flatten()
    {
        let mut pos = section;
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if !data[pos..].starts_with(b"xref") {
            continue;
        }
        pos += 4;
        while let Some((tok, next)) = next_token(data, pos) {
            pos = next;
            if tok == "trailer" {
                break;
            }
            let (Ok(start), Some((count_tok, next))) =
                (tok.parse::<usize>(), next_token(data, pos))
            else {
                break;
            };
            pos = next;
            let Ok(count) = count_tok.parse::<usize>() else {
                break;
            };
            if count > 4_000_000 || map.len() > 4_000_000 {
                break;
            }
            let mut ok = true;
            for i in 0..count {
                let entry = (|| {
                    let (off, n1) = next_token(data, pos)?;
                    let (_gen, n2) = next_token(data, n1)?;
                    let (kind, n3) = next_token(data, n2)?;
                    pos = n3;
                    Some((off, kind))
                })();
                match entry {
                    Some((off, kind)) if kind == "n" => {
                        if let (Ok(off), Ok(num)) = (off.parse::<usize>(), u32::try_from(start + i))
                        {
                            map.insert(num, off);
                        }
                    }
                    Some(_) => {}
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
        }
    }
    map
}

/// Decode the page offset hint table at the start of the
/// combined hint stream. `page_count` is `/N`; without it
/// the per-page columns have no length and the table is
/// refused by name.
fn decode_page_offset_table(
    stream: &[u8],
    page_count: Option<usize>,
    first_page_object: Option<u32>,
    hint_offset: usize,
    hint_length: usize,
) -> Result<PageOffsetHintTable, String> {
    let pages = page_count.ok_or_else(|| {
        "page offset hint table cannot be decoded without a usable /N page count".to_string()
    })?;
    if pages == 0 || pages > MAX_HINT_PAGES {
        return Err(format!(
            "page offset hint table claims {pages} pages, past the \
             {MAX_HINT_PAGES}-page cap"
        ));
    }
    let mut bits = BitReader::new(stream);
    // Header (Table F.3): five 32-bit baselines interleaved
    // with eight 16-bit column widths, 36 bytes in all.
    let least_objects = bits.get(32)?;
    let first_page_raw = usize_of(bits.get(32)?);
    let width_objects = usize_of(bits.get(16)?);
    let least_page_length = bits.get(32)?;
    let width_page_length = usize_of(bits.get(16)?);
    let least_content_offset = bits.get(32)?;
    let width_content_offset = usize_of(bits.get(16)?);
    let least_content_length = bits.get(32)?;
    let width_content_length = usize_of(bits.get(16)?);
    let width_shared_count = usize_of(bits.get(16)?);
    let width_shared_id = usize_of(bits.get(16)?);
    let width_numerator = usize_of(bits.get(16)?);
    let denominator = usize_of(bits.get(16)?);
    bits.align_byte();

    // Per-page columns (Table F.4 items in column order).
    let delta_objects = bits.column(pages, width_objects)?;
    let delta_page_length = bits.column(pages, width_page_length)?;
    let delta_content_offset = bits.column(pages, width_content_offset)?;
    let delta_content_length = bits.column(pages, width_content_length)?;
    let shared_counts = bits.column(pages, width_shared_count)?;
    let total_refs: usize = shared_counts
        .iter()
        .map(|&n| usize_of(n))
        .fold(0usize, usize::saturating_add);
    if total_refs > MAX_HINT_SHARED_REFS {
        return Err(format!(
            "page offset hint table claims {total_refs} shared \
             references, past the {MAX_HINT_SHARED_REFS} cap"
        ));
    }
    let shared_ids = bits.column(total_refs, width_shared_id)?;
    let numerators = bits.column(total_refs, width_numerator)?;

    let mut out = Vec::with_capacity(pages);
    let mut logical_offset = first_page_raw;
    let mut ref_at = 0usize;
    let mut next_first_object: Option<u64> = None;
    for page in 0..pages {
        let object_count = usize_of(least_objects.saturating_add(delta_objects[page]));
        let length = usize_of(least_page_length.saturating_add(delta_page_length[page]));
        let first_object = match page {
            0 => first_page_object.map(u64::from),
            1 => Some(1),
            _ => next_first_object,
        };
        next_first_object = first_object.map(|first| first.saturating_add(object_count as u64));
        let count = usize_of(shared_counts[page]);
        let mut shared = Vec::with_capacity(count);
        for _ in 0..count {
            shared.push(SharedReference {
                id: usize_of(shared_ids[ref_at]),
                numerator: usize_of(numerators[ref_at]),
            });
            ref_at += 1;
        }
        out.push(PageHint {
            first_object: first_object.and_then(|n| u32::try_from(n).ok()),
            offset: adjust_offset(logical_offset, hint_offset, hint_length),
            object_count,
            length,
            content_offset: usize_of(
                least_content_offset.saturating_add(delta_content_offset[page]),
            ),
            content_length: usize_of(
                least_content_length.saturating_add(delta_content_length[page]),
            ),
            shared,
        });
        logical_offset = logical_offset.saturating_add(length);
    }
    Ok(PageOffsetHintTable {
        shared_denominator: denominator,
        pages: out,
        byte_len: bits.byte_len(),
    })
}

/// Decode the shared object hint table at `/S` in the
/// combined hint stream.
fn decode_shared_object_table(
    stream: &[u8],
    at: usize,
    first_page_object: Option<u32>,
    first_page_raw_offset: Option<usize>,
    hint_offset: usize,
    hint_length: usize,
) -> Result<SharedObjectHintTable, String> {
    let table = stream.get(at..).ok_or_else(|| {
        format!(
            "/S {at} is outside the {}-byte combined hint stream",
            stream.len()
        )
    })?;
    let mut bits = BitReader::new(table);
    // Header (Table F.5): four 32-bit values, a 16-bit
    // width, a 32-bit least length, a 16-bit width.
    let first_shared_object = u32::try_from(bits.get(32)?)
        .map_err(|_| "first shared object number overflows".to_string())?;
    let first_shared_raw = usize_of(bits.get(32)?);
    let first_page_entries = usize_of(bits.get(32)?);
    // Header item 4 is the total entry count (first-page
    // plus shared-section groups), as byte-range readers
    // (poppler, qpdf) interpret it.
    let total_entries = usize_of(bits.get(32)?);
    let width_objects = usize_of(bits.get(16)?);
    let least_length = bits.get(32)?;
    let width_length = usize_of(bits.get(16)?);
    bits.align_byte();

    if total_entries < first_page_entries {
        return Err(format!(
            "shared object hint table claims {first_page_entries} \
             first-page groups out of {total_entries} total groups"
        ));
    }
    let section_entries = total_entries - first_page_entries;
    let total = total_entries;
    if total > MAX_HINT_GROUPS {
        return Err(format!(
            "shared object hint table claims {total} groups, past \
             the {MAX_HINT_GROUPS}-group cap"
        ));
    }
    // Group columns (Table F.6): length deltas, signature
    // flags (a set flag is followed inline by 128 signature
    // bits), then object counts minus one.
    let delta_lengths = bits.column(total, width_length)?;
    if width_objects > 32 {
        return Err(format!(
            "shared object group count width {width_objects} bits exceeds 32"
        ));
    }
    let mut signatures = Vec::with_capacity(total);
    for _ in 0..total {
        let present = bits.get(1)? == 1;
        if present {
            // Skip the 16-byte signature.
            for _ in 0..4 {
                bits.get(32)?;
            }
        }
        signatures.push(present);
    }
    bits.align_byte();
    let objects_minus_one = bits.column(total, width_objects)?;

    let mut groups = Vec::with_capacity(total);
    let mut first_page_logical = first_page_raw_offset;
    let mut section_logical = first_shared_raw;
    let mut first_page_next_object = first_page_object.map(u64::from);
    let mut section_next_object = u64::from(first_shared_object);
    for index in 0..total {
        let first_page = index < first_page_entries;
        let length = usize_of(least_length.saturating_add(delta_lengths[index]));
        let object_count = usize_of(objects_minus_one[index].saturating_add(1));
        let (logical, first_object) = if first_page {
            let at = first_page_logical;
            if let Some(cursor) = first_page_logical.as_mut() {
                *cursor = cursor.saturating_add(length);
            }
            let object = first_page_next_object;
            first_page_next_object = object.map(|first| first.saturating_add(object_count as u64));
            (at, object)
        } else {
            let at = Some(section_logical);
            section_logical = section_logical.saturating_add(length);
            let object = Some(section_next_object);
            section_next_object = section_next_object.saturating_add(object_count as u64);
            (at, object)
        };
        groups.push(SharedGroupHint {
            first_object: first_object.and_then(|n| u32::try_from(n).ok()),
            // Without a page table the first-page groups have
            // no known starting offset; 0 marks that and the
            // cross-checks skip it.
            offset: logical
                .map(|raw| adjust_offset(raw, hint_offset, hint_length))
                .unwrap_or(0),
            object_count,
            length,
            signature_present: signatures[index],
            first_page,
        });
    }
    Ok(SharedObjectHintTable {
        first_shared_object,
        first_shared_offset: adjust_offset(first_shared_raw, hint_offset, hint_length),
        first_page_entries,
        section_entries,
        total_entries,
        groups,
        byte_len: bits.byte_len(),
    })
}

/// Decode the hint stream(s) named by `/H` and cross-validate
/// the tables against the file. Every failure becomes a
/// warning; nothing here can refuse the document.
fn decode_and_validate_hints(data: &[u8], lin: &mut Linearization) {
    let (Some(hint_offset), Some(hint_length)) = (lin.hint_offset, lin.hint_length) else {
        return;
    };
    if hint_offset >= data.len() || hint_offset.saturating_add(hint_length) > data.len() {
        return; // Already warned as outside the file.
    }
    if file_is_encrypted(data, lin) {
        return; // Ciphertext: dictionary validated, contents skipped.
    }
    let mut warnings: Vec<String> = Vec::new();
    let (dict, mut combined, object_end) = match hint_stream_bytes(data, hint_offset) {
        Ok(parts) => parts,
        Err(e) => {
            lin.warnings
                .push(format!("hint stream at byte {hint_offset}: {e}"));
            return;
        }
    };
    // /H's length is the whole stream object; a producer
    // counting only the stream data (or a stale value) breaks
    // the logical-offset adjustment byte-range readers do.
    let extent = object_end.saturating_sub(hint_offset);
    if hint_length != extent && hint_length != extent + 1 {
        warnings.push(format!(
            "linearization /H length {hint_length} does not match the \
             primary hint stream object extent {extent} bytes at byte \
             {hint_offset}; hint offsets are adjusted by the declared length"
        ));
    }
    let mut overflow = false;
    if let (Some(overflow_offset), Some(overflow_length)) =
        (lin.overflow_hint_offset, lin.overflow_hint_length)
    {
        if (overflow_offset > 0 || overflow_length > 0)
            && !ranges_overlap(hint_offset, hint_length, overflow_offset, overflow_length)
            && overflow_offset < data.len()
            && overflow_offset.saturating_add(overflow_length) <= data.len()
        {
            match hint_stream_bytes(data, overflow_offset) {
                Ok((_, bytes, overflow_end)) => {
                    let overflow_extent = overflow_end.saturating_sub(overflow_offset);
                    if overflow_length != overflow_extent && overflow_length != overflow_extent + 1
                    {
                        warnings.push(format!(
                            "linearization /H overflow length {overflow_length} \
                             does not match the overflow hint stream object \
                             extent {overflow_extent} bytes at byte {overflow_offset}"
                        ));
                    }
                    if combined.len().saturating_add(bytes.len()) > MAX_HINT_DECODED {
                        warnings.push(format!(
                            "combined hint stream exceeds the {} MiB cap; \
                             overflow hint stream at byte {overflow_offset} ignored",
                            MAX_HINT_DECODED / (1024 * 1024)
                        ));
                    } else {
                        combined.extend_from_slice(&bytes);
                        overflow = true;
                    }
                }
                Err(e) => warnings.push(format!(
                    "overflow hint stream at byte {overflow_offset}: {e}; \
                     tables spanning into it cannot be decoded"
                )),
            }
        }
    }

    let mut hints = HintTables {
        shared_table_offset: dict_number(&dict, "S"),
        outline_table_offset: dict_number(&dict, "O"),
        thumbnail_table_offset: dict_number(&dict, "T"),
        decoded_len: combined.len(),
        overflow,
        ..HintTables::default()
    };
    for (name, offset) in [
        ("outline /O", hints.outline_table_offset),
        ("thumbnail /T", hints.thumbnail_table_offset),
    ] {
        if let Some(offset) = offset {
            if offset >= combined.len() {
                warnings.push(format!(
                    "hint stream dictionary {name} offset {offset} is \
                     outside the {}-byte combined hint stream",
                    combined.len()
                ));
            }
        }
    }

    if combined.iter().all(|&b| b == 0) {
        warnings.push(
            "hint stream contents are all zero (placeholder hint \
             tables); byte-range readers cannot use them"
                .into(),
        );
        lin.hints = Some(hints);
        lin.warnings.extend(warnings);
        return;
    }

    // Page offset table first; the shared table's first-page
    // groups start where it says the first page starts.
    let mut first_page_raw_offset = None;
    match decode_page_offset_table(
        &combined,
        lin.page_count,
        lin.first_page_object,
        hint_offset,
        hint_length,
    ) {
        Ok(table) => {
            if let Some(s) = hints.shared_table_offset {
                if table.byte_len > s {
                    warnings.push(format!(
                        "page offset hint table occupies {} bytes but /S \
                         places the shared object hint table at byte {s}",
                        table.byte_len
                    ));
                } else if s > table.byte_len {
                    warnings.push(format!(
                        "page offset hint table occupies {} bytes but /S \
                         places the shared object hint table at byte {s} \
                         ({} unexplained bytes between the tables)",
                        table.byte_len,
                        s - table.byte_len
                    ));
                }
            }
            first_page_raw_offset = table.pages.first().map(|page| {
                // Recover the logical offset the adjustment
                // came from for the shared-group cursor.
                if page.offset >= hint_offset.saturating_add(hint_length) {
                    page.offset - hint_length
                } else {
                    page.offset
                }
            });
            hints.page_offset = Some(table);
        }
        Err(e) => warnings.push(format!("page offset hint table: {e}")),
    }
    match hints.shared_table_offset {
        Some(s) => match decode_shared_object_table(
            &combined,
            s,
            lin.first_page_object,
            first_page_raw_offset,
            hint_offset,
            hint_length,
        ) {
            Ok(table) => {
                if s.saturating_add(table.byte_len) > combined.len() {
                    warnings.push(format!(
                        "shared object hint table at /S {s} occupies {} \
                         bytes, past the {}-byte combined hint stream",
                        table.byte_len,
                        combined.len()
                    ));
                }
                hints.shared_object = Some(table);
            }
            Err(e) => warnings.push(format!("shared object hint table: {e}")),
        },
        None => warnings.push(
            "hint stream dictionary has no usable /S (shared object \
             hint table offset)"
                .into(),
        ),
    }

    cross_validate_hints(data, lin, &hints, &mut warnings);
    if warnings.len() > MAX_HINT_WARNINGS {
        let suppressed = warnings.len() - MAX_HINT_WARNINGS;
        warnings.truncate(MAX_HINT_WARNINGS);
        warnings.push(format!(
            "and {suppressed} further hint-stream warning(s) suppressed"
        ));
    }
    lin.hints = Some(hints);
    lin.warnings.extend(warnings);
}

/// Cross-validate decoded hint tables against the actual
/// xref entries, object headers, and section bounds.
fn cross_validate_hints(
    data: &[u8],
    lin: &Linearization,
    hints: &HintTables,
    warnings: &mut Vec<String>,
) {
    let entries = xref_entry_map(data, lin);
    // An offset must land on the predicted object: by xref
    // entry when the table gave one, else by the object
    // header actually sitting there.
    let check_offset =
        |warnings: &mut Vec<String>, what: &str, object: Option<u32>, offset: usize| {
            if offset >= data.len() {
                warnings.push(format!(
                    "{what} offset {offset} is outside the {}-byte file",
                    data.len()
                ));
                return;
            }
            if let Some(object) = object {
                if let Some(&xref_offset) = entries.get(&object) {
                    if xref_offset != offset {
                        warnings.push(format!(
                            "{what} places object {object} at byte {offset}, \
                         but the cross-reference entry is at byte {xref_offset}"
                        ));
                        return;
                    }
                }
                match parse_obj_header(&data[offset..]) {
                    Some((found, _)) if found == object => {}
                    Some((found, _)) => warnings.push(format!(
                        "{what} offset {offset} lands on object {found}, \
                     not the predicted object {object}"
                    )),
                    None => warnings.push(format!(
                        "{what} offset {offset} does not land on an \
                     indirect object header"
                    )),
                }
            }
        };

    if let Some(table) = &hints.page_offset {
        for (index, page) in table.pages.iter().enumerate() {
            let what = format!("page offset hint table page {}", index + 1);
            check_offset(warnings, &what, page.first_object, page.offset);
            if page.object_count == 0 {
                warnings.push(format!("{what} claims zero objects"));
            }
            if page.length == 0 || page.offset.saturating_add(page.length) > data.len() {
                warnings.push(format!(
                    "{what} length {} at byte {} runs past the {}-byte file",
                    page.length,
                    page.offset,
                    data.len()
                ));
            }
            // Contents offset/length hints are not checked
            // against the page section: qpdf writes placeholder
            // lengths there (see module docs).
            if index == 0 {
                if let Some(end) = lin.first_page_end {
                    if page.offset.saturating_add(page.length) > end {
                        warnings.push(format!(
                            "page offset hint table first page ends at byte \
                             {}, past the first-page section end /E {end}",
                            page.offset.saturating_add(page.length)
                        ));
                    }
                }
            }
            if let Some(next) = table.pages.get(index + 1) {
                if next.offset <= page.offset {
                    warnings.push(format!(
                        "page offset hint table page {} offset {} does not \
                         follow page {} offset {}",
                        index + 2,
                        next.offset,
                        index + 1,
                        page.offset
                    ));
                } else if page.offset.saturating_add(page.length) > next.offset && index > 0 {
                    // The first page section also holds shared
                    // objects, so only later pages are checked
                    // for overlap with the next page.
                    warnings.push(format!(
                        "{what} ends at byte {}, overlapping page {} at \
                         byte {}",
                        page.offset.saturating_add(page.length),
                        index + 2,
                        next.offset
                    ));
                }
            }
            if !page.shared.is_empty() && table.shared_denominator == 0 {
                warnings.push(format!(
                    "{what} lists shared references but the table's \
                     Contents fraction denominator is zero"
                ));
            }
            // Shared-reference ids are not range-checked
            // against the group count: qpdf's ids exceed it
            // (see module docs).
        }
    }

    if let Some(table) = &hints.shared_object {
        if table.section_entries > 0 {
            check_offset(
                warnings,
                "shared object hint table header",
                Some(table.first_shared_object),
                table.first_shared_offset,
            );
        }
        for (index, group) in table.groups.iter().enumerate() {
            let what = format!("shared object hint table group {index}");
            // First-page groups have offset 0 only when the
            // page table failed to decode; skip those.
            if group.offset != 0 || !group.first_page {
                check_offset(warnings, &what, group.first_object, group.offset);
            }
            if group.length == 0 || group.offset.saturating_add(group.length) > data.len() {
                warnings.push(format!(
                    "{what} length {} at byte {} runs past the {}-byte file",
                    group.length,
                    group.offset,
                    data.len()
                ));
            }
            if group.first_page {
                if let Some(end) = lin.first_page_end {
                    if group.offset != 0 && group.offset.saturating_add(group.length) > end {
                        warnings.push(format!(
                            "{what} ends at byte {}, past the first-page \
                             section end /E {end}",
                            group.offset.saturating_add(group.length)
                        ));
                    }
                }
            } else if let Some(main) = lin.main_section_offset {
                if group.offset.saturating_add(group.length) > main {
                    warnings.push(format!(
                        "{what} ends at byte {}, past the main \
                         cross-reference section at byte {main}",
                        group.offset.saturating_add(group.length)
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------- parsing helpers

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The file's first indirect object: (number, dictionary text,
/// offset just past `endobj`). Only the head of the file is
/// searched — a linearization dictionary must be the first
/// object, right after the header.
fn first_object_dict(data: &[u8]) -> Option<(u32, String, usize)> {
    let window = data.len().min(4096);
    let mut i = 0;
    while i < window {
        if data[i].is_ascii_digit() && (i == 0 || matches!(data[i - 1], b'\n' | b'\r')) {
            if let Some((num, body_start)) = parse_obj_header(&data[i..]) {
                let body = &data[i + body_start..];
                let end = find_bytes(body, b"endobj")?;
                let dict = latin1(&body[..end]);
                return Some((num, dict, i + body_start + end + "endobj".len()));
            }
        }
        i += 1;
    }
    None
}

/// Dictionary text of the indirect object at an exact offset.
fn object_dict_at(data: &[u8], offset: usize) -> Option<String> {
    let (_, body_start) = parse_obj_header(data.get(offset..)?)?;
    let body = &data[offset + body_start..];
    let end = find_bytes(body, b"endobj")?;
    Some(latin1(&body[..end]))
}

fn parse_obj_header(s: &[u8]) -> Option<(u32, usize)> {
    let text = latin1(&s[..s.len().min(64)]);
    let mut parts = text.split_whitespace();
    let num: u32 = parts.next()?.parse().ok()?;
    let _gen: u32 = parts.next()?.parse().ok()?;
    if parts.next()? != "obj" {
        return None;
    }
    let pos = find_bytes(s, b"obj")? + 3;
    let mut idx = pos;
    while idx < s.len() && matches!(s[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    Some((num, idx))
}

/// True when `offset` starts a cross-reference table (`xref`)
/// or an indirect cross-reference stream object (`/Type /XRef`
/// or a `/W` entry array in its dictionary).
fn points_at_xref(data: &[u8], offset: usize) -> bool {
    if offset >= data.len() {
        return false;
    }
    let mut pos = offset;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if data[pos..].starts_with(b"xref") {
        return true;
    }
    match object_dict_at(data, pos) {
        Some(dict) => crate::scan::has_type(&dict, "XRef") || find_key(&dict, "/W").is_some(),
        None => false,
    }
}

/// Section offset (`xref` keyword or stream object) for a
/// `/T` value: `/T` itself when it points at a section, or
/// the `xref` keyword just before it when `/T` points at the
/// main table's first entry (the Annex F definition), with
/// only a subsection header between keyword and entry.
fn main_section_offset(data: &[u8], t: usize) -> Option<usize> {
    if points_at_xref(data, t) {
        let mut pos = t;
        while pos < data.len() && data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        return Some(pos);
    }
    let window_start = t.saturating_sub(64);
    let window = &data[window_start..t];
    let rel = window.windows(4).rposition(|w| w == b"xref")?;
    let between = &window[rel + 4..];
    // Between keyword and first entry: whitespace and the
    // subsection header's two integers, nothing else.
    if between
        .iter()
        .all(|b| b.is_ascii_whitespace() || b.is_ascii_digit())
        && between.iter().filter(|b| b.is_ascii_digit()).count() >= 2
    {
        Some(window_start + rel)
    } else {
        None
    }
}

/// Shape of a classic cross-reference table at `offset`:
/// (subsection count, first subsection's start object, free
/// entry count). `None` for an xref stream or an unparseable
/// table — shape checks only apply to tables.
fn table_shape(data: &[u8], offset: usize) -> Option<(usize, usize, usize)> {
    let mut pos = offset;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if !data[pos..].starts_with(b"xref") {
        return None;
    }
    pos += 4;
    let mut subsections = 0usize;
    let mut first_start = 0usize;
    let mut free = 0usize;
    loop {
        let (tok, next) = next_token(data, pos)?;
        pos = next;
        if tok == "trailer" {
            return Some((subsections, first_start, free));
        }
        let start: usize = tok.parse().ok()?;
        let (count_tok, next) = next_token(data, pos)?;
        pos = next;
        let count: usize = count_tok.parse().ok()?;
        if count > 4_000_000 {
            return None;
        }
        if subsections == 0 {
            first_start = start;
        }
        subsections += 1;
        for _ in 0..count {
            let (_off, n1) = next_token(data, pos)?;
            let (_gen, n2) = next_token(data, n1)?;
            let (kind, n3) = next_token(data, n2)?;
            pos = n3;
            if kind == "f" {
                free += 1;
            }
        }
    }
}

/// Whitespace-delimited token at/after `pos`.
fn next_token(data: &[u8], mut pos: usize) -> Option<(String, usize)> {
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= data.len() {
        return None;
    }
    let start = pos;
    while pos < data.len() && !data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    Some((latin1(&data[start..pos]), pos))
}

/// `/Prev` of the cross-reference section at `offset`: the
/// trailer dictionary of a table, or the stream dictionary of
/// an xref stream. Bounded search so a missing trailer cannot
/// scan the whole file.
fn section_prev(data: &[u8], offset: usize) -> Option<usize> {
    if offset >= data.len() {
        return None;
    }
    let mut pos = offset;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if data[pos..].starts_with(b"xref") {
        let window = &data[pos..data.len().min(pos + 1_048_576)];
        let trailer_at = find_bytes(window, b"trailer")?;
        let text = latin1(&window[trailer_at..]);
        let dict_at = text.find("<<")?;
        let (dict, _) = extract_balanced_dict(&text[dict_at..])?;
        dict_number(dict, "Prev")
    } else {
        let dict = object_dict_at(data, pos)?;
        dict_number(&dict, "Prev")
    }
}

fn last_startxref(data: &[u8]) -> Option<usize> {
    let mut from = 0;
    let mut last = None;
    while let Some(rel) = find_bytes(&data[from..], b"startxref") {
        let at = from + rel + "startxref".len();
        let text = latin1(&data[at..data.len().min(at + 32)]);
        if let Some(tok) = text.split_whitespace().next() {
            if let Ok(offset) = tok.parse::<usize>() {
                last = Some(offset);
            }
        }
        from = at;
    }
    last
}

/// Shared with the scan layer: whole name tokens, `#xx`
/// escapes decoded, string mentions skipped.
use crate::scan::{dict_number, find_key};

fn dict_value_token(dict: &str, key: &str) -> Option<String> {
    crate::scan::key_value_rest(dict, key)?
        .split_whitespace()
        .next()
        .map(|t| t.trim_end_matches(['>', '/']).to_string())
}

/// `/Key [a b ...]` as an array of integers.
fn dict_int_array(dict: &str, key: &str) -> Option<Vec<usize>> {
    let rest = crate::scan::key_value_rest(dict, key)?.trim_start();
    let arr = rest.strip_prefix('[')?;
    let end = arr.find(']')?;
    let nums: Vec<usize> = arr[..end]
        .split_whitespace()
        .map(|t| t.parse::<usize>().ok())
        .collect::<Option<Vec<_>>>()?;
    Some(nums)
}

/// Balanced `<< ... >>` at the start of `s` (literal strings
/// skipped as units). Same contract as the scan layer's.
fn extract_balanced_dict(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if !s.starts_with("<<") {
        return None;
    }
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                i += 1;
                let mut string_depth = 1usize;
                while i < bytes.len() && string_depth > 0 {
                    match bytes[i] {
                        b'\\' => i += 1,
                        b'(' => string_depth += 1,
                        b')' => string_depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some((&s[..i], i));
                }
            }
            b'<' => {
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replace the fixed-width digits after `key` in the
    /// linearization dictionary with `value` (same width, so
    /// no offset in the file shifts).
    fn patch_lin_number(pdf: &mut [u8], key: &str, value: usize) {
        // Byte offsets, not string indices: the binary header
        // comment makes latin-1/lossy string indices drift.
        let at = find_bytes(pdf, key.as_bytes()).unwrap() + key.len();
        let digits_start = at
            + pdf[at..]
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
        let width = pdf[digits_start..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let patched = format!("{value:0width$}");
        assert_eq!(patched.len(), width, "value must fit the field");
        pdf[digits_start..digits_start + width].copy_from_slice(patched.as_bytes());
    }

    #[test]
    fn sample_linearization_is_clean() {
        let pdf = crate::sample::linearized_sample_pdf();
        let lin = validate_linearized(&pdf).expect("linearized sample");
        assert!(lin.is_clean(), "{:?}", lin.warnings);
        assert_eq!(lin.dict_object, 6);
        assert_eq!(lin.version.as_deref(), Some("1.0"));
        assert_eq!(lin.file_length, Some(pdf.len()));
        assert_eq!(lin.first_page_object, Some(9));
        assert_eq!(lin.page_count, Some(2));
        assert!(lin.hint_offset.is_some());
        // /H length is the hint stream object's extent.
        let hint_at = lin.hint_offset.unwrap();
        assert_eq!(
            hint_at + lin.hint_length.unwrap(),
            lin.first_page_end.unwrap()
        );
        assert_eq!(lin.overflow_hint_offset, None);
        assert!(lin.first_xref_offset.is_some());
        assert!(lin.main_xref_offset.unwrap() > lin.first_xref_offset.unwrap());
        assert!(lin.first_page_end.unwrap() < lin.main_xref_offset.unwrap());
    }

    #[test]
    fn non_linearized_files_claim_nothing() {
        assert!(validate_linearized(&crate::sample::sample_pdf()).is_none());
        assert!(validate_linearized(&crate::sample::compressed_sample_pdf()).is_none());
        assert!(validate_linearized(&crate::sample::hybrid_sample_pdf()).is_none());
        assert!(validate_linearized(b"not a pdf").is_none());
    }

    #[test]
    fn stale_length_and_main_xref_are_warnings() {
        // Incremental update appended after linearization: /L
        // and startxref no longer describe the linearized
        // layout.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let first_xref = validate_linearized(&pdf)
            .unwrap()
            .first_xref_offset
            .unwrap();
        let update_at = pdf.len();
        pdf.extend_from_slice(b"5 0 obj\n<< /Title (Updated title) >>\nendobj\n");
        let xref_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n5 1\n{update_at:010} 00000 n \n\
                 trailer\n<< /Size 13 /Root 7 0 R /Info 5 0 R /Prev {first_xref} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("/L declares")),
            "{:?}",
            lin.warnings
        );
        assert!(
            lin.warnings.iter().any(|w| w.contains("startxref")),
            "{:?}",
            lin.warnings
        );
    }

    #[test]
    fn wrong_hint_first_page_and_page_count_are_warnings() {
        let mut pdf = crate::sample::linearized_sample_pdf();
        patch_lin_number(&mut pdf, "/H [", 999_999);
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("/H")),
            "{:?}",
            lin.warnings
        );

        let mut pdf = crate::sample::linearized_sample_pdf();
        patch_lin_number(&mut pdf, "/T ", 20);
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("/T")),
            "{:?}",
            lin.warnings
        );

        // /O and /N are cross-checked against the page tree.
        let mut lin = validate_linearized(&crate::sample::linearized_sample_pdf()).unwrap();
        lin.cross_check_pages(&[9, 1]);
        assert!(lin.is_clean(), "{:?}", lin.warnings);
        let mut pdf = crate::sample::linearized_sample_pdf();
        patch_lin_number(&mut pdf, "/O ", 8);
        patch_lin_number(&mut pdf, "/N ", 7);
        let mut lin = validate_linearized(&pdf).unwrap();
        lin.cross_check_pages(&[9, 1]);
        assert!(
            lin.warnings.iter().any(|w| w.contains("/O names object 8")),
            "{:?}",
            lin.warnings
        );
        assert!(
            lin.warnings.iter().any(|w| w.contains("/N declares 7")),
            "{:?}",
            lin.warnings
        );
    }

    /// Byte offset of `num 0 obj` at a line boundary.
    fn object_offset(pdf: &[u8], num: u32) -> usize {
        let needle = format!("\n{num} 0 obj");
        find_bytes(pdf, needle.as_bytes()).unwrap() + 1
    }

    /// (start, end) of the hint stream's data in the sample.
    fn hint_payload_range(pdf: &[u8]) -> (usize, usize) {
        let lin = validate_linearized(pdf).unwrap();
        let hint_at = lin.hint_offset.unwrap();
        let stream_at = find_bytes(&pdf[hint_at..], b"stream\n").unwrap() + hint_at;
        let start = stream_at + "stream\n".len();
        let dict = latin1(&pdf[hint_at..stream_at]);
        let len = dict_number(&dict, "Length").unwrap();
        (start, start + len)
    }

    #[test]
    fn sample_hint_tables_decode_and_cross_validate() {
        let pdf = crate::sample::linearized_sample_pdf();
        let lin = validate_linearized(&pdf).unwrap();
        assert!(lin.is_clean(), "{:?}", lin.warnings);
        let hints = lin.hints.as_ref().expect("decoded hints");
        assert!(!hints.overflow);
        let page_table = hints.page_offset.as_ref().expect("page table");
        assert_eq!(hints.shared_table_offset, Some(page_table.byte_len));
        assert_eq!(page_table.pages.len(), 2);
        assert_eq!(page_table.pages[0].first_object, Some(9));
        assert_eq!(page_table.pages[0].offset, object_offset(&pdf, 9));
        assert_eq!(page_table.pages[0].object_count, 2);
        assert!(page_table.pages[0].shared.is_empty());
        assert_eq!(page_table.pages[1].first_object, Some(1));
        assert_eq!(page_table.pages[1].offset, object_offset(&pdf, 1));
        assert_eq!(page_table.pages[1].shared.len(), 1);
        assert_eq!(page_table.pages[1].shared[0].id, 1);
        let shared = hints.shared_object.as_ref().expect("shared table");
        assert_eq!(shared.first_page_entries, 2);
        assert_eq!(shared.section_entries, 0);
        assert_eq!(shared.total_entries, 2);
        assert_eq!(shared.first_shared_object, 3);
        assert_eq!(shared.first_shared_offset, object_offset(&pdf, 3));
        assert_eq!(shared.groups.len(), 2);
        assert_eq!(shared.groups[0].first_object, Some(9));
        assert_eq!(shared.groups[0].offset, object_offset(&pdf, 9));
        assert_eq!(shared.groups[0].object_count, 2);
        assert_eq!(shared.groups[1].first_object, Some(11));
        assert_eq!(shared.groups[1].offset, object_offset(&pdf, 11));
        assert!(shared.groups.iter().all(|g| g.first_page));
    }

    #[test]
    fn placeholder_and_corrupt_hints_warn_by_name() {
        // All-zero placeholder tables.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let (start, end) = hint_payload_range(&pdf);
        for byte in &mut pdf[start..end] {
            *byte = 0;
        }
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("placeholder")),
            "{:?}",
            lin.warnings
        );
        assert!(lin.hints.as_ref().unwrap().page_offset.is_none());

        // Corrupt the stored first-page offset (header bytes
        // 4..8): cross-validation against the xref must name it.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let (start, _) = hint_payload_range(&pdf);
        pdf[start + 6] ^= 0xff;
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings
                .iter()
                .any(|w| w.contains("page offset hint table page 1")),
            "{:?}",
            lin.warnings
        );

        // /S pointing outside the combined stream.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let hint_at = validate_linearized(&pdf).unwrap().hint_offset.unwrap();
        let s_at = find_bytes(&pdf[hint_at..], b"/S ").unwrap() + hint_at;
        pdf[s_at + 3..s_at + 13].copy_from_slice(b"0000009999");
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings
                .iter()
                .any(|w| w.contains("shared object hint table")),
            "{:?}",
            lin.warnings
        );
        assert!(lin.hints.as_ref().unwrap().shared_object.is_none());
        // The page table still decoded: one bad table does
        // not take the other down with it.
        assert!(lin.hints.as_ref().unwrap().page_offset.is_some());

        // A shared header claiming an absurd first-page
        // group count is refused by name, not allocated.
        let mut pdf = crate::sample::linearized_sample_pdf();
        let lin = validate_linearized(&pdf).unwrap();
        let s = lin.hints.as_ref().unwrap().shared_table_offset.unwrap();
        let (start, _) = hint_payload_range(&pdf);
        // First-page entry count is header bytes 8..12.
        pdf[start + s + 8..start + s + 12].copy_from_slice(&[0xff; 4]);
        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("first-page groups")),
            "{:?}",
            lin.warnings
        );
    }

    #[test]
    fn overflow_hint_stream_is_appended() {
        // Move the shared table into an overflow hint stream
        // (object 13, inserted before the main xref): the
        // primary stream keeps only the page table (its
        // /Length shrinks; the old shared bytes stay as
        // ignored padding inside the object extent), /H gains
        // an overflow pair (spliced into the linearization
        // dictionary, shifting every later offset), and /L,
        // /T, /Prev, both xref tables and startxref are
        // patched to match. All patched fields are
        // fixed-width in the sample.
        let pdf = crate::sample::linearized_sample_pdf();
        let lin = validate_linearized(&pdf).unwrap();
        let s = lin.hints.as_ref().unwrap().shared_table_offset.unwrap();
        let (start, end) = hint_payload_range(&pdf);
        let pair_len = b" 0000000000 0000000000".len();
        let mut shared_bytes = pdf[start + s..end].to_vec();
        // The dictionary splice shifts every later object, so
        // the stored logical locations shift with it: the
        // shared header's first-shared offset (bytes 4..8)
        // here, the page header's first-page offset below.
        let stored = u32::from_be_bytes(shared_bytes[4..8].try_into().unwrap());
        shared_bytes[4..8].copy_from_slice(&(stored + pair_len as u32).to_be_bytes());
        let overflow = {
            let mut out = format!(
                "13 0 obj\n<< /Length {:010} >>\nstream\n",
                shared_bytes.len()
            )
            .into_bytes();
            out.extend_from_slice(&shared_bytes);
            out.extend_from_slice(b"\nendstream\nendobj\n");
            out
        };
        let shift = overflow.len();
        let main_at = lin.main_section_offset.unwrap();
        let first_xref_at = lin.first_xref_offset.unwrap();
        let hint_at = lin.hint_offset.unwrap();

        // Splice the overflow pair into /H.
        let h_at = find_bytes(&pdf, b"/H [").unwrap();
        let h_close = find_bytes(&pdf[h_at..], b"]").unwrap() + h_at;
        let pair = b" 0000000000 0000000000";
        let delta = pair_len;
        let mut pdf = pdf.clone();
        pdf.splice(h_close..h_close, pair.iter().copied());
        // Insert the overflow object before the main xref
        // (itself shifted by the dictionary splice).
        let overflow_at = main_at + delta;
        pdf.splice(overflow_at..overflow_at, overflow.iter().copied());

        let patch10 = |pdf: &mut [u8], at: usize, value: usize| {
            pdf[at..at + 10].copy_from_slice(format!("{value:010}").as_bytes());
        };
        // /H numbers: primary offset shifts, overflow pair
        // names the inserted object.
        let mut numbers = Vec::new();
        let mut i = h_at;
        while numbers.len() < 4 {
            if pdf[i].is_ascii_digit() {
                let digit_start = i;
                while pdf[i].is_ascii_digit() {
                    i += 1;
                }
                numbers.push(digit_start);
            } else {
                i += 1;
            }
        }
        patch10(&mut pdf, numbers[0], hint_at + delta);
        patch10(&mut pdf, numbers[2], overflow_at);
        patch10(&mut pdf, numbers[3], shift);
        // Stored first-page offset (page header bytes 4..8
        // of the payload, itself shifted by the splice).
        let payload_at = start + delta;
        let stored = u32::from_be_bytes(pdf[payload_at + 4..payload_at + 8].try_into().unwrap());
        pdf[payload_at + 4..payload_at + 8].copy_from_slice(&(stored + delta as u32).to_be_bytes());
        // Primary /Length now covers the page table only.
        let length_at = find_bytes(&pdf[hint_at + delta..], b"/Length ").unwrap() + hint_at + delta;
        patch10(&mut pdf, length_at + 8, s);
        // First-page xref entries (objects 6-12) shift.
        let first_entries = first_xref_at + delta + "xref\n6 7\n".len();
        for entry in 0..7 {
            let at = first_entries + entry * 20;
            let value: usize = latin1(&pdf[at..at + 10]).parse().unwrap();
            patch10(&mut pdf, at, value + delta);
        }
        // Main xref entries (objects 1-5; entry 0 is free)
        // shift by the dictionary splice only.
        let main_entries = overflow_at + shift + "xref\n0 6\n".len() + 20;
        for entry in 0..5 {
            let at = main_entries + entry * 20;
            let value: usize = latin1(&pdf[at..at + 10]).parse().unwrap();
            patch10(&mut pdf, at, value + delta);
        }
        let total = pdf.len();
        patch_lin_number(&mut pdf, "/L ", total);
        patch_lin_number(&mut pdf, "/E ", lin.first_page_end.unwrap() + delta);
        patch_lin_number(
            &mut pdf,
            "/T ",
            lin.main_xref_offset.unwrap() + delta + shift,
        );
        let prev_at = find_bytes(&pdf, b"/Prev ").unwrap();
        patch10(&mut pdf, prev_at + 6, overflow_at + shift);
        // startxref now points at the shifted first table
        // (same digit count in this fixture).
        let startxref_at = pdf.windows(10).rposition(|w| w == b"startxref\n").unwrap() + 10;
        let digits = pdf[startxref_at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let patched = format!("{}", first_xref_at + delta);
        assert_eq!(patched.len(), digits);
        pdf[startxref_at..startxref_at + digits].copy_from_slice(patched.as_bytes());
        // Object 13 now exists.
        let mut from = 0;
        while let Some(rel) = find_bytes(&pdf[from..], b"/Size 13") {
            pdf[from + rel + 6..from + rel + 8].copy_from_slice(b"14");
            from += rel + 8;
        }

        let lin = validate_linearized(&pdf).unwrap();
        assert!(lin.is_clean(), "{:?}", lin.warnings);
        assert_eq!(lin.overflow_hint_offset, Some(overflow_at));
        assert_eq!(lin.overflow_hint_length, Some(shift));
        let hints = lin.hints.as_ref().expect("decoded hints");
        assert!(hints.overflow);
        assert_eq!(hints.decoded_len, s + shared_bytes.len());
        let shared = hints.shared_object.as_ref().expect("shared table");
        assert_eq!(shared.groups.len(), 2);
        assert_eq!(shared.groups[1].offset, object_offset(&pdf, 11));

        // A zeroed overflow pair is named, not silently
        // accepted (byte-range readers reject it).
        let mut zeroed = pdf.clone();
        patch10(&mut zeroed, numbers[2], 0);
        patch10(&mut zeroed, numbers[3], 0);
        let lin = validate_linearized(&zeroed).unwrap();
        assert!(
            lin.warnings.iter().any(|w| w.contains("[0 0]")),
            "{:?}",
            lin.warnings
        );
    }

    #[test]
    fn flate_hint_stream_and_signature_groups_decode() {
        // A FlateDecode hint object (stored-block zlib, built
        // here) decodes through the scan layer's strict path.
        let payload: Vec<u8> = (0u8..80).collect();
        let mut zlib = vec![0x78, 0x01, 0x01];
        zlib.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        zlib.extend_from_slice(&(!(payload.len() as u16)).to_le_bytes());
        zlib.extend_from_slice(&payload);
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in &payload {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
        let mut object = format!(
            "12 0 obj\n<< /Length {} /S 40 /Filter /FlateDecode >>\nstream\n",
            zlib.len()
        )
        .into_bytes();
        object.extend_from_slice(&zlib);
        object.extend_from_slice(b"\nendstream\nendobj\n");
        let (dict, decoded, _) = hint_stream_bytes(&object, 0).unwrap();
        assert_eq!(dict_number(&dict, "S"), Some(40));
        assert_eq!(decoded, payload);

        // A shared group carrying a 16-byte signature: the
        // decoder skips it and still reads the count column.
        let mut bits: Vec<bool> = Vec::new();
        let put = |bits: &mut Vec<bool>, value: u64, width: usize| {
            for shift in (0..width).rev() {
                bits.push((value >> shift) & 1 == 1);
            }
        };
        put(&mut bits, 20, 32); // first shared object
        put(&mut bits, 500, 32); // its raw offset
        put(&mut bits, 0, 32); // first-page entries
        put(&mut bits, 1, 32); // section entries
        put(&mut bits, 2, 16); // objects-minus-one width
        put(&mut bits, 100, 32); // least group length
        put(&mut bits, 3, 16); // length-delta width
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        put(&mut bits, 5, 3); // length delta
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        put(&mut bits, 1, 1); // signature present
        bits.extend(std::iter::repeat_n(true, 128));
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        put(&mut bits, 2, 2); // objects minus one
        let mut stream = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                stream[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        let table = decode_shared_object_table(&stream, 0, None, None, 0, 0).unwrap();
        assert_eq!(table.groups.len(), 1);
        assert!(table.groups[0].signature_present);
        assert_eq!(table.groups[0].object_count, 3);
        assert_eq!(table.groups[0].length, 105);
        assert_eq!(table.groups[0].offset, 500);
        assert_eq!(table.groups[0].first_object, Some(20));
    }

    #[test]
    fn hint_decoding_never_panics_on_truncation_or_mutation() {
        let pdf = crate::sample::linearized_sample_pdf();
        for len in 0..=pdf.len() {
            let _ = validate_linearized(&pdf[..len]);
        }
        // Flip every byte of the hint payload and of the
        // linearization dictionary region in turn.
        let (start, end) = hint_payload_range(&pdf);
        for at in (0..200).chain(start..end) {
            let mut mutated = pdf.clone();
            mutated[at] ^= 0xff;
            let _ = validate_linearized(&mutated);
        }
        // Absurd page counts are refused by cap.
        let err = decode_page_offset_table(&[0u8; 64], Some(MAX_HINT_PAGES + 1), Some(9), 0, 0)
            .unwrap_err();
        assert!(err.contains("cap"), "{err}");
    }

    #[test]
    fn proof11_overflow_pair_overlapping_primary_warns() {
        // Splice an overflow pair into /H that names the
        // primary hint stream itself (every later offset
        // shifted by the splice and patched, as in the
        // overflow test). Appending the primary stream to
        // itself decoded "clean" before: the tables fit in
        // the first copy and the duplicate was invisible.
        let pdf = crate::sample::linearized_sample_pdf();
        let lin = validate_linearized(&pdf).unwrap();
        let (start, _end) = hint_payload_range(&pdf);
        let pair = b" 0000000000 0000000000";
        let delta = pair.len();
        let hint_at = lin.hint_offset.unwrap();
        let hint_len = lin.hint_length.unwrap();
        let first_xref_at = lin.first_xref_offset.unwrap();
        let main_at = lin.main_section_offset.unwrap();
        let h_at = find_bytes(&pdf, b"/H [").unwrap();
        let h_close = find_bytes(&pdf[h_at..], b"]").unwrap() + h_at;
        let mut pdf = pdf.clone();
        pdf.splice(h_close..h_close, pair.iter().copied());
        let patch10 = |pdf: &mut [u8], at: usize, value: usize| {
            pdf[at..at + 10].copy_from_slice(format!("{value:010}").as_bytes());
        };
        let mut numbers = Vec::new();
        let mut i = h_at;
        while numbers.len() < 4 {
            if pdf[i].is_ascii_digit() {
                let digit_start = i;
                while pdf[i].is_ascii_digit() {
                    i += 1;
                }
                numbers.push(digit_start);
            } else {
                i += 1;
            }
        }
        patch10(&mut pdf, numbers[0], hint_at + delta);
        patch10(&mut pdf, numbers[2], hint_at + delta);
        patch10(&mut pdf, numbers[3], hint_len);
        let payload_at = start + delta;
        let stored = u32::from_be_bytes(pdf[payload_at + 4..payload_at + 8].try_into().unwrap());
        pdf[payload_at + 4..payload_at + 8].copy_from_slice(&(stored + delta as u32).to_be_bytes());
        let first_entries = first_xref_at + delta + "xref\n6 7\n".len();
        for entry in 0..7 {
            let at = first_entries + entry * 20;
            let value: usize = latin1(&pdf[at..at + 10]).parse().unwrap();
            patch10(&mut pdf, at, value + delta);
        }
        let main_entries = main_at + delta + "xref\n0 6\n".len() + 20;
        for entry in 0..5 {
            let at = main_entries + entry * 20;
            let value: usize = latin1(&pdf[at..at + 10]).parse().unwrap();
            patch10(&mut pdf, at, value + delta);
        }
        let total = pdf.len();
        patch_lin_number(&mut pdf, "/L ", total);
        patch_lin_number(&mut pdf, "/E ", lin.first_page_end.unwrap() + delta);
        patch_lin_number(&mut pdf, "/T ", lin.main_xref_offset.unwrap() + delta);
        let prev_at = find_bytes(&pdf, b"/Prev ").unwrap();
        patch10(&mut pdf, prev_at + 6, main_at + delta);
        let startxref_at = pdf.windows(10).rposition(|w| w == b"startxref\n").unwrap() + 10;
        let digits = pdf[startxref_at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let patched = format!("{}", first_xref_at + delta);
        assert_eq!(patched.len(), digits);
        pdf[startxref_at..startxref_at + digits].copy_from_slice(patched.as_bytes());

        let lin = validate_linearized(&pdf).unwrap();
        assert!(
            lin.warnings
                .iter()
                .any(|w| w.contains("overflow") && w.contains("overlap")),
            "{:?}",
            lin.warnings
        );
        let hints = lin.hints.as_ref().expect("decoded hints");
        assert!(!hints.overflow, "duplicate primary not appended");
    }
}
