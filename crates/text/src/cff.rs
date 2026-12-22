//! CFF (Compact Font Format) outline parsing — Type 2 charstrings.
//!
//! This is what makes CJK text render on Linux: Noto Sans/Serif CJK
//! ship as CID-keyed CFF faces inside a `.ttc`, and most `.otf` fonts
//! (URW, Adobe, ...) are name-keyed CFF. Implemented from Adobe
//! Technical Note #5176 (CFF) and #5177 (Type 2 charstrings), std
//! only, like the rest of the text engine.
//!
//! Scope: header, Name/Top DICT/String/Global Subr INDEXes, Private
//! DICT local subrs, CID FDArray/FDSelect, and the full Type 2
//! path/hint/subr/arithmetic operator set. Cubic Bézier segments are
//! flattened to on-curve polyline points (adaptive subdivision in
//! font units) because [`Outline`] carries quadratic points; at
//! text sizes the flattening error is far below a pixel.
//!
//! Limits: CFF2 (variable) is rejected by the caller; `seac`-style
//! composite `endchar` (deprecated, absent from modern fonts) renders
//! the base glyph only via its charstring, accents are not composed;
//! hinting is parsed (so hint masks stay in sync) but not applied,
//! same as the glyf path.

use crate::font::{Contour, FontError, Outline, Point};

type Result<T> = std::result::Result<T, FontError>;

/// One INDEX: `(start, end)` byte ranges of each object, absolute
/// within the CFF table slice, plus the offset just past the INDEX.
struct Index {
    objects: Vec<(usize, usize)>,
    end: usize,
}

fn parse_index(data: &[u8], at: usize) -> Result<Index> {
    let count = u16_at(data, at)? as usize;
    if count == 0 {
        return Ok(Index {
            objects: Vec::new(),
            end: at + 2,
        });
    }
    let off_size = *data.get(at + 2).ok_or(FontError::UnexpectedEof)? as usize;
    if !(1..=4).contains(&off_size) {
        return Err(FontError::Malformed("CFF INDEX offset size"));
    }
    let offsets_at = at + 3;
    let mut offsets = Vec::with_capacity(count + 1);
    for i in 0..=count {
        let mut value = 0usize;
        for j in 0..off_size {
            let byte = *data
                .get(offsets_at + i * off_size + j)
                .ok_or(FontError::UnexpectedEof)?;
            value = (value << 8) | byte as usize;
        }
        offsets.push(value);
    }
    // Object data follows the offset array; offsets are 1-based.
    let data_at = offsets_at + (count + 1) * off_size - 1;
    // Offsets are 1-based from the first data byte: the first
    // must be exactly 1, or every object is gapped/shifted
    // relative to a conforming reader.
    if offsets[0] != 1 || offsets.windows(2).any(|w| w[1] < w[0]) {
        return Err(FontError::Malformed("CFF INDEX count/offset implausible"));
    }
    let mut objects = Vec::with_capacity(count);
    for i in 0..count {
        let (start, end) = (data_at + offsets[i], data_at + offsets[i + 1]);
        if start > end || end > data.len() {
            return Err(FontError::Malformed("CFF INDEX object out of range"));
        }
        objects.push((start, end));
    }
    let end = data_at + offsets[count];
    Ok(Index { objects, end })
}

fn u16_at(data: &[u8], at: usize) -> Result<u16> {
    let b = data.get(at..at + 2).ok_or(FontError::UnexpectedEof)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// A parsed DICT: operator -> operands. Two-byte operators are keyed
/// as `1200 + second_byte` (the conventional encoding).
#[cfg(test)]
fn parse_dict(data: &[u8]) -> Vec<(u16, Vec<f64>)> {
    parse_dict_strict(data).unwrap_or_default()
}

/// A DICT judged whole: trailing operands with no operator,
/// reserved bytes, truncated operands/escapes, a malformed real,
/// or budget overflow poison the entire DICT. Keeping the
/// entries parsed so far let a hostile tail hide a second
/// CharStrings/Private operator from this reader while another
/// reader saw it (or vice versa).
fn parse_dict_strict(data: &[u8]) -> Option<Vec<(u16, Vec<f64>)>> {
    let mut entries = Vec::new();
    let mut stack: Vec<f64> = Vec::new();
    // A malformed operand poisons its entry: the operator drops it
    // instead of recording a false-ready 0.0 value.
    let mut poisoned = false;
    // Hostile DICTs: cap entries/operands (real DICTs have dozens).
    let mut budget = 4096usize;
    let mut i = 0usize;
    while i < data.len() {
        budget = budget.saturating_sub(1);
        if budget == 0 || stack.len() > 256 || entries.len() > 256 {
            return None;
        }
        let b = data[i];
        match b {
            0..=21 => {
                let operands = std::mem::take(&mut stack);
                if b == 12 {
                    let Some(&b2) = data.get(i + 1) else {
                        return None;
                    };
                    if poisoned || entries.iter().any(|(op, _)| *op == 1200 + b2 as u16) {
                        return None;
                    }
                    entries.push((1200 + b2 as u16, operands));
                    i += 2;
                } else {
                    if poisoned || entries.iter().any(|(op, _)| *op == b as u16) {
                        return None;
                    }
                    entries.push((b as u16, operands));
                    i += 1;
                }
                poisoned = false;
            }
            28 => {
                let Some(bytes) = data.get(i + 1..i + 3) else {
                    return None;
                };
                stack.push(i16::from_be_bytes([bytes[0], bytes[1]]) as f64);
                i += 3;
            }
            29 => {
                let Some(bytes) = data.get(i + 1..i + 5) else {
                    return None;
                };
                stack.push(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64);
                i += 5;
            }
            30 => {
                // Real number, nibble encoded.
                let mut text = String::new();
                let mut valid = true;
                let mut terminated = false;
                i += 1;
                // Real-number nibble string is capped below.
                'real: while i < data.len() {
                    let byte = data[i];
                    i += 1;
                    for nibble in [byte >> 4, byte & 0xF] {
                        if text.len() > 64 {
                            valid = false;
                            break 'real;
                        }
                        match nibble {
                            0..=9 => text.push((b'0' + nibble) as char),
                            10 => text.push('.'),
                            11 => text.push('E'),
                            12 => text.push_str("E-"),
                            14 => text.push('-'),
                            15 => {
                                terminated = true;
                                break 'real;
                            }
                            _ => valid = false, // 13 is reserved
                        }
                    }
                }
                match text.parse::<f64>() {
                    Ok(v) if valid && terminated && v.is_finite() => stack.push(v),
                    _ => poisoned = true,
                }
            }
            32..=246 => {
                stack.push(b as f64 - 139.0);
                i += 1;
            }
            247..=250 => {
                let Some(&b2) = data.get(i + 1) else {
                    return None;
                };
                stack.push((b as f64 - 247.0) * 256.0 + b2 as f64 + 108.0);
                i += 2;
            }
            251..=254 => {
                let Some(&b2) = data.get(i + 1) else {
                    return None;
                };
                stack.push(-(b as f64 - 251.0) * 256.0 - b2 as f64 - 108.0);
                i += 2;
            }
            _ => return None, // 22..=27, 31, 255 are reserved in DICTs
        }
    }
    if poisoned || !stack.is_empty() {
        return None;
    }
    Some(entries)
}

/// DICT operand as a byte offset: must be finite, non-negative,
/// integral and inside the table. Operands are f64 so an i32
/// offset past 2^24 keeps its exact value instead of rounding
/// to a neighbouring table.
fn dict_offset(dict: &[(u16, Vec<f64>)], op: u16, len: usize) -> Option<usize> {
    // Exactly one operator entry with exactly one operand: a
    // duplicate CharStrings/FDArray/FDSelect operator or an
    // extra operand must not first-win into a different table
    // than another reader would use.
    let mut found = dict.iter().filter(|(o, _)| *o == op);
    let (_, operands) = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let [v] = operands.as_slice() else {
        return None;
    };
    let v = *v;
    if !v.is_finite() || v < 0.0 || v > len as f64 || v.fract() != 0.0 {
        return None;
    }
    Some(v as usize)
}

/// Subr number bias (TN #5177): depends on the subr count.
fn subr_bias(count: usize) -> i32 {
    if count < 1240 {
        107
    } else if count < 33900 {
        1131
    } else {
        32768
    }
}

/// A parsed CFF table, ready to interpret charstrings. All offsets
/// are relative to the start of the CFF table; the caller keeps the
/// table bytes alive (they live inside the font's shared buffer).
pub(crate) struct Cff {
    /// CharStrings INDEX objects, one per glyph.
    charstrings: Vec<(usize, usize)>,
    global_subrs: Vec<(usize, usize)>,
    /// Local subrs per Font DICT (one entry for name-keyed fonts).
    local_subrs: Vec<Vec<(usize, usize)>>,
    /// FDSelect: glyph -> Font DICT index (empty = always 0).
    fd_select: Vec<u8>,
}

impl Cff {
    /// Parse the `CFF ` table bytes.
    pub(crate) fn parse(data: &[u8]) -> Result<Cff> {
        if data.len() < 4 {
            return Err(FontError::UnexpectedEof);
        }
        if data[0] != 1 {
            // Major version 2 is CFF2 (variable fonts) — not yet.
            return Err(FontError::UnsupportedFlavor);
        }
        let header_size = data[2] as usize;
        if header_size < 4 || header_size > data.len() {
            return Err(FontError::Malformed("CFF header size"));
        }
        // Header offSize (byte 3) is 1..=4 in every conforming
        // CFF; 0 or 5+ names a layout no other reader would use.
        if !(1..=4).contains(&data[3]) {
            return Err(FontError::Malformed("CFF header offSize"));
        }
        let name_index = parse_index(data, header_size)?;
        if name_index.objects.len() != 1 || name_index.objects[0].0 == name_index.objects[0].1 {
            return Err(FontError::Malformed("CFF Name INDEX count"));
        }
        let top_index = parse_index(data, name_index.end)?;
        let &[(top_start, top_end)] = top_index.objects.as_slice() else {
            return Err(FontError::Malformed("CFF Top DICT count"));
        };
        let top = parse_dict_strict(&data[top_start..top_end])
            .ok_or(FontError::Malformed("CFF Top DICT malformed"))?;
        // String INDEX, then Global Subr INDEX (sequential layout).
        let string_index = parse_index(data, top_index.end)?;
        let global_index = parse_index(data, string_index.end)?;

        // Tables after the Global Subr INDEX only: an offset
        // aliasing the header/Name/Top/String/Global INDEXes
        // would read a different table than it names.
        let tables_at = global_index.end;
        let charstrings_at = dict_offset(&top, 17, data.len())
            .filter(|at| *at >= tables_at)
            .ok_or(FontError::Malformed("CFF CharStrings offset missing"))?;
        let charstrings = parse_index(data, charstrings_at)?.objects;
        if charstrings.is_empty() {
            return Err(FontError::Malformed("CFF CharStrings empty"));
        }

        // Local subrs: from the Top DICT Private (name-keyed) or from
        // each FDArray Font DICT's Private (CID-keyed, e.g. Noto CJK).
        let mut local_subrs = Vec::new();
        let mut fd_select = Vec::new();
        // A present FDArray/FDSelect operator that is duplicate,
        // fractional, or aliasing the header INDEXes is
        // malformed -- never a silent fall back to name-keyed
        // Private or FD 0 for every glyph.
        let has_fd_array = top.iter().any(|(op, _)| *op == 1236);
        let has_fd_select = top.iter().any(|(op, _)| *op == 1237);
        if has_fd_array {
            let fd_array_at = dict_offset(&top, 1236, data.len())
                .filter(|at| *at >= tables_at)
                .ok_or(FontError::Malformed("CFF FDArray offset malformed"))?;
            let fd_index = parse_index(data, fd_array_at)?;
            for &(start, end) in &fd_index.objects {
                let font_dict = parse_dict_strict(&data[start..end])
                    .ok_or(FontError::Malformed("CFF Font DICT malformed"))?;
                local_subrs.push(private_subrs(data, &font_dict, tables_at)?);
            }
            if local_subrs.is_empty() {
                return Err(FontError::Malformed("CFF FDArray empty"));
            }
            if has_fd_select {
                let fd_select_at = dict_offset(&top, 1237, data.len())
                    .filter(|at| *at >= tables_at)
                    .ok_or(FontError::Malformed("CFF FDSelect offset malformed"))?;
                fd_select =
                    parse_fd_select(data, fd_select_at, charstrings.len(), local_subrs.len())?;
            }
        } else if has_fd_select {
            return Err(FontError::Malformed("CFF FDSelect without FDArray"));
        } else {
            local_subrs.push(private_subrs(data, &top, tables_at)?);
        }

        Ok(Cff {
            charstrings,
            global_subrs: global_index.objects,
            local_subrs,
            fd_select,
        })
    }

    /// Interpret one glyph's Type 2 charstring into an outline.
    /// Corrupt charstrings yield whatever path was built before the
    /// error (usually empty) rather than panicking — same contract
    /// as the glyf path.
    pub(crate) fn outline(&self, data: &[u8], glyph: u16) -> Outline {
        let Some(&(start, end)) = self.charstrings.get(glyph as usize) else {
            return Outline::default();
        };
        let fd = self.fd_select.get(glyph as usize).copied().unwrap_or(0) as usize;
        let local = self
            .local_subrs
            .get(fd)
            .or_else(|| self.local_subrs.first())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let mut interp = Interp {
            data,
            global_subrs: &self.global_subrs,
            local_subrs: local,
            stack: Vec::new(),
            transient: [0.0; 32],
            x: 0.0,
            y: 0.0,
            contour: Vec::new(),
            contours: Vec::new(),
            have_point: false,
            width_seen: false,
            stem_count: 0,
            depth: 0,
            done: false,
            ops: 0,
        };
        interp.run(start, end);
        interp.finish_contour();
        Outline {
            contours: interp
                .contours
                .into_iter()
                .filter(|c| c.points.len() >= 2)
                .collect(),
        }
    }
}

/// Local subrs from a DICT's Private entry (op 18: size, offset).
/// The Subrs offset (Private op 19) is relative to the Private
/// DICT's own start.
fn private_subrs(
    data: &[u8],
    dict: &[(u16, Vec<f64>)],
    tables_at: usize,
) -> Result<Vec<(usize, usize)>> {
    // Exactly one Private operator with exactly (size, offset),
    // both integral: a duplicate, extra operand, or fractional
    // value must not be truncated/first-wins into a different
    // Private DICT than another reader would use.
    let privates: Vec<&[f64]> = dict
        .iter()
        .filter(|(op, _)| *op == 18)
        .map(|(_, v)| v.as_slice())
        .collect();
    let private = match privates.as_slice() {
        [] => return Ok(Vec::new()),
        [only] => *only,
        _ => return Err(FontError::Malformed("CFF duplicate Private operator")),
    };
    let [size, offset] = private else {
        return Err(FontError::Malformed("CFF Private DICT operand count"));
    };
    let (size, offset) = (*size, *offset);
    if !size.is_finite()
        || !offset.is_finite()
        || size < 0.0
        || offset < 0.0
        || size.fract() != 0.0
        || offset.fract() != 0.0
        || size > data.len() as f64
        || offset > data.len() as f64
        || offset < tables_at as f64
    {
        return Err(FontError::Malformed("CFF Private DICT out of range"));
    }
    let (size, offset) = (size as usize, offset as usize);
    let Some(private_bytes) = data.get(offset..offset.saturating_add(size)) else {
        return Err(FontError::Malformed("CFF Private DICT out of range"));
    };
    let private_dict = parse_dict_strict(private_bytes)
        .ok_or(FontError::Malformed("CFF Private DICT malformed"))?;
    let subrs: Vec<&[f64]> = private_dict
        .iter()
        .filter(|(op, _)| *op == 19)
        .map(|(_, v)| v.as_slice())
        .collect();
    let subrs_rel = match subrs.as_slice() {
        [] => return Ok(Vec::new()),
        [[only]] => *only,
        [_] => return Err(FontError::Malformed("CFF Subrs operand count")),
        _ => return Err(FontError::Malformed("CFF duplicate Subrs operator")),
    };
    if !subrs_rel.is_finite() || subrs_rel < 0.0 || subrs_rel.fract() != 0.0 {
        return Err(FontError::Malformed("CFF Subrs offset out of range"));
    }
    let at = offset
        .checked_add(subrs_rel as usize)
        .filter(|at| *at >= tables_at && *at <= data.len())
        .ok_or(FontError::Malformed("CFF Subrs offset out of range"))?;
    Ok(parse_index(data, at)?.objects)
}

/// FDSelect (format 0: one byte per glyph; format 3: ranges).
/// Every glyph must be covered exactly once, in order, by an FD
/// index that exists: gaps/duplicates previously defaulted to
/// FD 0 and out-of-range FDs fell back to the first local subrs.
fn parse_fd_select(data: &[u8], at: usize, glyphs: usize, fd_count: usize) -> Result<Vec<u8>> {
    let format = *data.get(at).ok_or(FontError::UnexpectedEof)?;
    let mut select = vec![0u8; glyphs];
    match format {
        0 => {
            for (glyph, slot) in select.iter_mut().enumerate() {
                let fd = *data.get(at + 1 + glyph).ok_or(FontError::UnexpectedEof)?;
                if fd as usize >= fd_count {
                    return Err(FontError::Malformed("CFF FDSelect FD out of range"));
                }
                *slot = fd;
            }
        }
        3 => {
            let ranges = u16_at(data, at + 1)? as usize;
            if ranges == 0 || ranges > glyphs {
                return Err(FontError::Malformed("CFF FDSelect range count"));
            }
            let mut pos = at + 3;
            let mut entries: Vec<(usize, u8)> = Vec::with_capacity(ranges);
            for _ in 0..ranges {
                let first = u16_at(data, pos)? as usize;
                let fd = *data.get(pos + 2).ok_or(FontError::UnexpectedEof)?;
                if fd as usize >= fd_count {
                    return Err(FontError::Malformed("CFF FDSelect FD out of range"));
                }
                if entries
                    .last()
                    .map_or(first != 0, |(prev, _)| first <= *prev)
                {
                    return Err(FontError::Malformed("CFF FDSelect ranges not exact"));
                }
                entries.push((first, fd));
                pos += 3;
            }
            // Sentinel: one past the last glyph, exactly.
            if u16_at(data, pos)? as usize != glyphs {
                return Err(FontError::Malformed("CFF FDSelect sentinel"));
            }
            for (i, &(first, fd)) in entries.iter().enumerate() {
                let next = entries.get(i + 1).map_or(glyphs, |(n, _)| *n);
                if next > glyphs {
                    return Err(FontError::Malformed("CFF FDSelect range past glyphs"));
                }
                for slot in select.iter_mut().take(next).skip(first) {
                    *slot = fd;
                }
            }
        }
        _ => return Err(FontError::Malformed("CFF FDSelect format")),
    }
    Ok(select)
}

struct Interp<'a> {
    data: &'a [u8],
    global_subrs: &'a [(usize, usize)],
    local_subrs: &'a [(usize, usize)],
    stack: Vec<f32>,
    transient: [f32; 32],
    x: f32,
    y: f32,
    contour: Vec<Point>,
    contours: Vec<Contour>,
    have_point: bool,
    /// The optional leading width operand has been consumed.
    width_seen: bool,
    stem_count: usize,
    depth: u32,
    done: bool,
    ops: usize,
}

impl Interp<'_> {
    fn run(&mut self, mut pc: usize, end: usize) {
        while pc < end && !self.done {
            self.ops += 1;
            if self.ops > 200_000 {
                return; // hostile charstring work cap
            }
            let b = self.data[pc];
            pc += 1;
            match b {
                28 => {
                    let Some(bytes) = self.data.get(pc..pc + 2) else {
                        return;
                    };
                    self.stack
                        .push(i16::from_be_bytes([bytes[0], bytes[1]]) as f32);
                    pc += 2;
                }
                32..=246 => self.stack.push(b as f32 - 139.0),
                247..=250 => {
                    let Some(&b2) = self.data.get(pc) else { return };
                    self.stack
                        .push((b as f32 - 247.0) * 256.0 + b2 as f32 + 108.0);
                    pc += 1;
                }
                251..=254 => {
                    let Some(&b2) = self.data.get(pc) else { return };
                    self.stack
                        .push(-(b as f32 - 251.0) * 256.0 - b2 as f32 - 108.0);
                    pc += 1;
                }
                255 => {
                    // 16.16 fixed point.
                    let Some(bytes) = self.data.get(pc..pc + 4) else {
                        return;
                    };
                    let raw = i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    self.stack.push(raw as f32 / 65536.0);
                    pc += 4;
                }
                12 => {
                    let Some(&b2) = self.data.get(pc) else { return };
                    pc += 1;
                    self.escape_op(b2);
                }
                _ => {
                    if !self.op(b, &mut pc, end) {
                        return;
                    }
                }
            }
            if self.stack.len() > 513 {
                return; // corrupt charstring; TN #5177 stack limit is 513
            }
        }
    }

    /// Drop the optional width operand: it may precede the first
    /// stem/hint/moveto/endchar operator, making the operand count
    /// odd where the operator itself takes pairs (or 1/5 for endchar
    /// seac form). `pairwise` operators take an even count.
    fn drop_width(&mut self, pairwise: bool) {
        if self.width_seen {
            return;
        }
        self.width_seen = true;
        let odd = self.stack.len() % 2 == 1;
        if odd == pairwise && !self.stack.is_empty() {
            self.stack.remove(0);
        }
    }

    fn finish_contour(&mut self) {
        if self.contour.len() >= 2 {
            // Drop a closing point identical to the start.
            if let (Some(first), Some(last)) = (self.contour.first(), self.contour.last()) {
                if first.x == last.x && first.y == last.y && self.contour.len() > 2 {
                    self.contour.pop();
                }
            }
            self.contours.push(Contour {
                points: std::mem::take(&mut self.contour),
            });
        } else {
            self.contour.clear();
        }
        self.have_point = false;
    }

    fn move_to(&mut self, x: f32, y: f32) {
        if !x.is_finite() || !y.is_finite() || self.contours.len() > 4096 {
            self.done = true;
            return;
        }
        self.finish_contour();
        self.x = x;
        self.y = y;
        self.contour.push(Point {
            x,
            y,
            on_curve: true,
        });
        self.have_point = true;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        if !x.is_finite() || !y.is_finite() || self.contour.len() > 65_536 {
            self.done = true;
            return;
        }
        if !self.have_point {
            self.move_to(self.x, self.y);
        }
        self.x = x;
        self.y = y;
        self.contour.push(Point {
            x,
            y,
            on_curve: true,
        });
    }

    fn curve_to(&mut self, c1: (f32, f32), c2: (f32, f32), end: (f32, f32)) {
        if ![c1.0, c1.1, c2.0, c2.1, end.0, end.1]
            .iter()
            .all(|v| v.is_finite())
            || self.contour.len() > 65_536
        {
            self.done = true;
            return;
        }
        if !self.have_point {
            self.move_to(self.x, self.y);
        }
        let start = (self.x, self.y);
        flatten_cubic(start, c1, c2, end, 0, &mut self.contour);
        self.x = end.0;
        self.y = end.1;
    }

    /// One-byte operator. Returns false to abort the charstring.
    fn op(&mut self, b: u8, pc: &mut usize, end: usize) -> bool {
        match b {
            // hstem, vstem, hstemhm, vstemhm: count stems for masks.
            1 | 3 | 18 | 23 => {
                self.drop_width(true);
                self.stem_count += self.stack.len() / 2;
                self.stack.clear();
            }
            // vmoveto / rmoveto / hmoveto
            4 => {
                self.drop_width(true);
                if let Some(&dy) = self.stack.last() {
                    let (x, y) = (self.x, self.y + dy);
                    self.move_to(x, y);
                }
                self.stack.clear();
            }
            21 => {
                self.drop_width(true);
                if self.stack.len() >= 2 {
                    let n = self.stack.len();
                    let (x, y) = (self.x + self.stack[n - 2], self.y + self.stack[n - 1]);
                    self.move_to(x, y);
                }
                self.stack.clear();
            }
            22 => {
                self.drop_width(true);
                if let Some(&dx) = self.stack.last() {
                    let (x, y) = (self.x + dx, self.y);
                    self.move_to(x, y);
                }
                self.stack.clear();
            }
            // rlineto / hlineto / vlineto (alternating)
            5 => {
                let args = std::mem::take(&mut self.stack);
                for pair in args.chunks_exact(2) {
                    self.line_to(self.x + pair[0], self.y + pair[1]);
                }
            }
            6 | 7 => {
                let args = std::mem::take(&mut self.stack);
                let mut horizontal = b == 6;
                for &d in &args {
                    if horizontal {
                        self.line_to(self.x + d, self.y);
                    } else {
                        self.line_to(self.x, self.y + d);
                    }
                    horizontal = !horizontal;
                }
            }
            // rrcurveto / hhcurveto / hvcurveto / vhcurveto / vvcurveto
            8 => {
                let args = std::mem::take(&mut self.stack);
                for c in args.chunks_exact(6) {
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + c[0], p0.1 + c[1]);
                    let c2 = (c1.0 + c[2], c1.1 + c[3]);
                    let e = (c2.0 + c[4], c2.1 + c[5]);
                    self.curve_to(c1, c2, e);
                }
            }
            27 => {
                // hhcurveto: optional leading dy1, then groups of 4.
                let mut args = std::mem::take(&mut self.stack);
                let mut dy1 = 0.0;
                if args.len() % 4 == 1 {
                    dy1 = args.remove(0);
                }
                for (i, c) in args.chunks_exact(4).enumerate() {
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + c[0], p0.1 + if i == 0 { dy1 } else { 0.0 });
                    let c2 = (c1.0 + c[1], c1.1 + c[2]);
                    let e = (c2.0 + c[3], c2.1);
                    self.curve_to(c1, c2, e);
                }
            }
            26 => {
                // vvcurveto: optional leading dx1, then groups of 4.
                let mut args = std::mem::take(&mut self.stack);
                let mut dx1 = 0.0;
                if args.len() % 4 == 1 {
                    dx1 = args.remove(0);
                }
                for (i, c) in args.chunks_exact(4).enumerate() {
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + if i == 0 { dx1 } else { 0.0 }, p0.1 + c[0]);
                    let c2 = (c1.0 + c[1], c1.1 + c[2]);
                    let e = (c2.0, c2.1 + c[3]);
                    self.curve_to(c1, c2, e);
                }
            }
            31 | 30 => {
                // hvcurveto (31) / vhcurveto (30): groups of 4,
                // alternating orientation, optional final delta.
                let args = std::mem::take(&mut self.stack);
                let mut horizontal_first = b == 31;
                let mut i = 0;
                while i + 4 <= args.len() {
                    let c = &args[i..i + 4];
                    let last_group = i + 4 >= args.len() - (args.len() % 4);
                    let extra = if last_group && args.len() % 4 == 1 {
                        args[args.len() - 1]
                    } else {
                        0.0
                    };
                    let p0 = (self.x, self.y);
                    let (c1, c2, e) = if horizontal_first {
                        let c1 = (p0.0 + c[0], p0.1);
                        let c2 = (c1.0 + c[1], c1.1 + c[2]);
                        let e = (c2.0 + extra, c2.1 + c[3]);
                        (c1, c2, e)
                    } else {
                        let c1 = (p0.0, p0.1 + c[0]);
                        let c2 = (c1.0 + c[1], c1.1 + c[2]);
                        let e = (c2.0 + c[3], c2.1 + extra);
                        (c1, c2, e)
                    };
                    self.curve_to(c1, c2, e);
                    horizontal_first = !horizontal_first;
                    i += 4;
                }
            }
            // rcurveline / rlinecurve
            24 => {
                let args = std::mem::take(&mut self.stack);
                let mut i = 0;
                while i + 6 <= args.len().saturating_sub(2) {
                    let c = &args[i..i + 6];
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + c[0], p0.1 + c[1]);
                    let c2 = (c1.0 + c[2], c1.1 + c[3]);
                    let e = (c2.0 + c[4], c2.1 + c[5]);
                    self.curve_to(c1, c2, e);
                    i += 6;
                }
                if args.len() >= 2 {
                    let n = args.len();
                    self.line_to(self.x + args[n - 2], self.y + args[n - 1]);
                }
            }
            25 => {
                let args = std::mem::take(&mut self.stack);
                let mut i = 0;
                while i + 2 <= args.len().saturating_sub(6) {
                    self.line_to(self.x + args[i], self.y + args[i + 1]);
                    i += 2;
                }
                if args.len() >= 6 {
                    let c = &args[args.len() - 6..];
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + c[0], p0.1 + c[1]);
                    let c2 = (c1.0 + c[2], c1.1 + c[3]);
                    let e = (c2.0 + c[4], c2.1 + c[5]);
                    self.curve_to(c1, c2, e);
                }
            }
            // hintmask / cntrmask: stem operands may precede, then
            // ceil(stem_count/8) mask bytes follow in the stream.
            19 | 20 => {
                if !self.stack.is_empty() {
                    self.drop_width(true);
                    self.stem_count += self.stack.len() / 2;
                    self.stack.clear();
                }
                let mask_bytes = self.stem_count.div_ceil(8);
                *pc = (*pc + mask_bytes).min(end);
            }
            // callsubr / callgsubr
            10 | 29 => {
                let Some(number) = self.stack.pop() else {
                    return false;
                };
                let subrs = if b == 10 {
                    self.local_subrs
                } else {
                    self.global_subrs
                };
                let index = number as i32 + subr_bias(subrs.len());
                let Some(&(start, sub_end)) =
                    usize::try_from(index).ok().and_then(|i| subrs.get(i))
                else {
                    return false;
                };
                if self.depth >= 10 {
                    return false;
                }
                self.depth += 1;
                self.run(start, sub_end);
                self.depth -= 1;
            }
            11 => return false, // return: stop this (sub)charstring
            14 => {
                // endchar; 4/5 operands = deprecated seac composite,
                // which we do not compose (base path already drawn).
                self.done = true;
                self.stack.clear();
            }
            _ => return false, // reserved/unknown operator
        }
        true
    }

    /// Two-byte (12 xx) operators: flex, arithmetic, storage.
    fn escape_op(&mut self, b2: u8) {
        match b2 {
            // hflex / flex / hflex1 / flex1
            34 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 7 {
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + a[0], p0.1);
                    let c2 = (c1.0 + a[1], c1.1 + a[2]);
                    let e = (c2.0 + a[3], c2.1);
                    self.curve_to(c1, c2, e);
                    let p1 = (self.x, self.y);
                    let c1 = (p1.0 + a[4], p1.1);
                    let c2 = (c1.0 + a[5], c1.1 - a[2]);
                    let e = (c2.0 + a[6], c2.1);
                    self.curve_to(c1, c2, e);
                }
            }
            35 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 12 {
                    for c in a.chunks_exact(6).take(2) {
                        let p0 = (self.x, self.y);
                        let c1 = (p0.0 + c[0], p0.1 + c[1]);
                        let c2 = (c1.0 + c[2], c1.1 + c[3]);
                        let e = (c2.0 + c[4], c2.1 + c[5]);
                        self.curve_to(c1, c2, e);
                    }
                }
            }
            36 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 9 {
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + a[0], p0.1 + a[1]);
                    let c2 = (c1.0 + a[2], c1.1 + a[3]);
                    let e = (c2.0 + a[4], c2.1);
                    self.curve_to(c1, c2, e);
                    let p1 = (self.x, self.y);
                    let c1 = (p1.0 + a[5], p1.1);
                    let c2 = (c1.0 + a[6], c1.1 + a[7]);
                    let e = (c2.0 + a[8], p0.1);
                    self.curve_to(c1, c2, e);
                }
            }
            37 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 11 {
                    let start = (self.x, self.y);
                    let mut dx = 0.0;
                    let mut dy = 0.0;
                    for c in a[..6].chunks_exact(6) {
                        dx += c[0] + c[2] + c[4];
                        dy += c[1] + c[3] + c[5];
                        let p0 = (self.x, self.y);
                        let c1 = (p0.0 + c[0], p0.1 + c[1]);
                        let c2 = (c1.0 + c[2], c1.1 + c[3]);
                        let e = (c2.0 + c[4], c2.1 + c[5]);
                        self.curve_to(c1, c2, e);
                    }
                    let c = &a[6..11];
                    dx += c[0] + c[2];
                    dy += c[1] + c[3];
                    let p0 = (self.x, self.y);
                    let c1 = (p0.0 + c[0], p0.1 + c[1]);
                    let c2 = (c1.0 + c[2], c1.1 + c[3]);
                    // Final point closes back to the start's x or y,
                    // whichever accumulated displacement is larger.
                    let e = if dx.abs() > dy.abs() {
                        (c2.0 + c[4], start.1)
                    } else {
                        (start.0, c2.1 + c[4])
                    };
                    self.curve_to(c1, c2, e);
                }
            }
            // Arithmetic / storage (TN #5177 Table 3).
            9 => {
                if let Some(v) = self.stack.last_mut() {
                    *v = v.abs();
                }
            }
            10 | 11 | 12 | 15 | 24 => {
                let Some(b) = self.stack.pop() else { return };
                let Some(a) = self.stack.pop() else { return };
                self.stack.push(match b2 {
                    10 => a + b,
                    11 => a - b,
                    12 => {
                        if b == 0.0 {
                            0.0
                        } else {
                            a / b
                        }
                    }
                    15 => {
                        if a == b {
                            1.0
                        } else {
                            0.0
                        }
                    }
                    _ => a * b,
                });
            }
            14 => {
                if let Some(v) = self.stack.last_mut() {
                    *v = -*v;
                }
            }
            18 => {
                self.stack.pop(); // drop
            }
            20 => {
                // put: value index ->
                let Some(idx) = self.stack.pop() else { return };
                let Some(value) = self.stack.pop() else {
                    return;
                };
                if let Some(slot) = self.transient.get_mut(idx as usize) {
                    *slot = value;
                }
            }
            21 => {
                // get: index -> transient value
                if let Some(idx) = self.stack.pop() {
                    let value = self.transient.get(idx as usize).copied().unwrap_or(0.0);
                    self.stack.push(value);
                }
            }
            22 => {
                // ifelse: a b c d -> a if c <= d else b
                let (Some(d), Some(c), Some(b), Some(a)) = (
                    self.stack.pop(),
                    self.stack.pop(),
                    self.stack.pop(),
                    self.stack.pop(),
                ) else {
                    return;
                };
                self.stack.push(if c <= d { a } else { b });
            }
            23 => {
                // random: deterministic 0.5 — outline shape must not
                // vary between runs.
                self.stack.push(0.5);
            }
            26 => {
                if let Some(v) = self.stack.last_mut() {
                    *v = v.max(0.0).sqrt();
                }
            }
            27 => {
                if let Some(&v) = self.stack.last() {
                    self.stack.push(v); // dup
                }
            }
            28 => {
                let n = self.stack.len();
                if n >= 2 {
                    self.stack.swap(n - 1, n - 2); // exch
                }
            }
            29 => {
                // index: copy the element n deep (0 = top).
                if let Some(idx) = self.stack.pop() {
                    let value = self
                        .stack
                        .get(self.stack.len().saturating_sub(1 + idx as usize))
                        .copied()
                        .unwrap_or(0.0);
                    self.stack.push(value);
                }
            }
            30 => {
                // roll: n j -> rotate top n elements by j.
                let Some(j) = self.stack.pop() else { return };
                let Some(n) = self.stack.pop() else { return };
                let n = (n as usize).min(self.stack.len());
                if n > 1 {
                    let start = self.stack.len() - n;
                    let shift = (j as i32).rem_euclid(n as i32) as usize;
                    self.stack[start..].rotate_right(shift);
                }
            }
            _ => {
                // Reserved escape operators: clear the stack so a
                // following path operator is not fed stale operands.
                self.stack.clear();
            }
        }
    }
}

/// Flatten a cubic Bézier into on-curve points appended to `out`
/// (excluding the start, including the end). Tolerance is in font
/// units: 0.5 units at 1000 upem is ~0.008 px at 16 px text.
fn flatten_cubic(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
    depth: u32,
    out: &mut Vec<Point>,
) {
    // Flatness: max distance of control points from the chord.
    let flat = |p: (f32, f32)| {
        let (dx, dy) = (p3.0 - p0.0, p3.1 - p0.1);
        let len = (dx * dx + dy * dy).sqrt();
        if len < 0.001 {
            let (ex, ey) = (p.0 - p0.0, p.1 - p0.1);
            (ex * ex + ey * ey).sqrt()
        } else {
            ((p.0 - p0.0) * dy - (p.1 - p0.1) * dx).abs() / len
        }
    };
    if depth >= 12 || (flat(p1) < 0.5 && flat(p2) < 0.5) {
        out.push(Point {
            x: p3.0,
            y: p3.1,
            on_curve: true,
        });
        return;
    }
    let mid = |a: (f32, f32), b: (f32, f32)| ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0);
    let (a, b, c) = (mid(p0, p1), mid(p1, p2), mid(p2, p3));
    let (d, e) = (mid(a, b), mid(b, c));
    let m = mid(d, e);
    flatten_cubic(p0, a, d, m, depth + 1, out);
    flatten_cubic(m, e, c, p3, depth + 1, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_cff_inputs() {
        for data in [
            &b""[..],
            b"\x01",
            b"\x02\x00\x04\x00",
            b"\x01\x00\x04\x00\x00\x00",
        ] {
            assert!(Cff::parse(data).is_err());
        }
        // Truncations/mutations of a dict/index soup never panic.
        let mut state = 7u32;
        for _ in 0..200 {
            let data: Vec<u8> = (0..256)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = parse_index(&data, 0);
            let _ = parse_dict(&data);
            let _ = Cff::parse(&data);
        }
        // Unbounded DICT operand stack is capped.
        let dict = parse_dict(&vec![32u8; 100_000]);
        assert!(dict.iter().all(|(_, v)| v.len() <= 257));
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_dict_fractional_offset_and_malformed_real_refused() {
        assert_eq!(dict_offset(&[(17, vec![1.9])], 17, 100), None);
        assert_eq!(dict_offset(&[(17, vec![2.0])], 17, 100), Some(2));
        // Real "1E" (nibbles 1,B,F) then operator 17: malformed operand
        // must not become a false-ready 0.0 entry.
        let entries = parse_dict(&[30, 0x1B, 0xFF, 17]);
        assert!(entries.iter().all(|(op, _)| *op != 17), "{entries:?}");
        // Reserved nibble 13 inside a real poisons it too.
        let entries = parse_dict(&[30, 0x1D, 0x2F, 17]);
        assert!(entries.iter().all(|(op, _)| *op != 17), "{entries:?}");
        // Well-formed real 1.5 still parses.
        let entries = parse_dict(&[30, 0x1A, 0x5F, 17]);
        assert_eq!(entries, vec![(17, vec![1.5])]);
    }
}

#[cfg(test)]
mod proof139_tests {
    use super::*;
    #[test]
    fn proof139_cff_fdselect_and_private_exact() {
        // FDSelect format 3: first range must start at glyph 0,
        // range starts strictly increase, sentinel must be the
        // glyph count, and zero ranges cover nothing.
        assert!(
            parse_fd_select(&[3, 0, 1, 0, 2, 0, 0, 4], 0, 4, 1).is_err(),
            "first != 0"
        );
        assert!(
            parse_fd_select(&[3, 0, 2, 0, 0, 0, 0, 0, 1, 0, 4], 0, 4, 2).is_err(),
            "duplicate range start"
        );
        assert!(
            parse_fd_select(&[3, 0, 1, 0, 0, 0, 0, 3], 0, 4, 1).is_err(),
            "sentinel"
        );
        assert!(
            parse_fd_select(&[3, 0, 0, 0, 4], 0, 4, 1).is_err(),
            "zero ranges"
        );
        assert_eq!(
            parse_fd_select(&[3, 0, 1, 0, 0, 0, 0, 4], 0, 4, 1).unwrap(),
            vec![0, 0, 0, 0]
        );
        // FD index naming no Font DICT refuses in both formats.
        assert!(
            parse_fd_select(&[0, 7], 0, 1, 1).is_err(),
            "format 0 FD range"
        );
        assert!(
            parse_fd_select(&[3, 0, 1, 0, 0, 7, 0, 4], 0, 4, 1).is_err(),
            "format 3 FD range"
        );
        // Private DICT size/offset: exact arity, integral values,
        // no duplicate operator; fractional values must not be
        // truncated into a different Private DICT.
        let mut data = vec![0u8; 64];
        assert!(
            private_subrs(&data, &[(18, vec![2.5, 10.0])], 0).is_err(),
            "fractional size"
        );
        assert!(
            private_subrs(&data, &[(18, vec![2.0, 10.5])], 0).is_err(),
            "fractional offset"
        );
        assert!(
            private_subrs(&data, &[(18, vec![2.0, 10.0, 99.0])], 0).is_err(),
            "extra operand"
        );
        assert!(
            private_subrs(&data, &[(18, vec![2.0, 10.0]), (18, vec![2.0, 20.0])], 0).is_err(),
            "duplicate Private operator"
        );
        // Subrs offset (Private op 19) fractional: real 5.5 then op 19.
        data[10..14].copy_from_slice(&[30, 0x5A, 0x5F, 19]);
        assert!(
            private_subrs(&data, &[(18, vec![4.0, 10.0])], 0).is_err(),
            "fractional Subrs"
        );
    }
}

#[cfg(test)]
mod proof142_tests {
    use super::*;

    fn index(objects: &[&[u8]]) -> Vec<u8> {
        let mut out = (objects.len() as u16).to_be_bytes().to_vec();
        if objects.is_empty() {
            return out;
        }
        out.push(1); // offSize
        let mut at = 1u8;
        out.push(at);
        for obj in objects {
            at += obj.len() as u8;
            out.push(at);
        }
        for obj in objects {
            out.extend_from_slice(obj);
        }
        out
    }

    fn minimal_cff(name: &[&[u8]], top: &[&[u8]]) -> Vec<u8> {
        // Header + Name/Top/String/Global INDEXes, then CharStrings.
        // Top DICT operand is a 5-byte i32, so its size is fixed
        // before the CharStrings offset is known.
        let top_dict = |charstrings_at: i32| {
            let mut d = vec![29u8];
            d.extend_from_slice(&charstrings_at.to_be_bytes());
            d.push(17);
            d
        };
        let build = |charstrings_at: i32| {
            let mut data = vec![1u8, 0, 4, 4];
            data.extend(index(name));
            let tops: Vec<Vec<u8>> = top
                .iter()
                .map(|t| {
                    if t.is_empty() {
                        top_dict(charstrings_at)
                    } else {
                        t.to_vec()
                    }
                })
                .collect();
            data.extend(index(
                &tops.iter().map(|t| t.as_slice()).collect::<Vec<_>>(),
            ));
            data.extend(index(&[]));
            data.extend(index(&[]));
            data
        };
        let mut data = build(0);
        let charstrings_at = data.len() as i32;
        data = build(charstrings_at);
        data.extend(index(&[&[14u8]]));
        data
    }

    #[test]
    fn proof142_cff_dict_and_index_judged_whole() {
        assert_eq!(dict_offset(&[(17, vec![2.0])], 17, 100), Some(2));
        assert_eq!(
            dict_offset(&[(17, vec![2.0, 99.0])], 17, 100),
            None,
            "extra operand"
        );
        assert_eq!(
            dict_offset(&[(17, vec![2.0]), (17, vec![3.0])], 17, 100),
            None,
            "duplicate operator"
        );
        // A DICT is judged whole: trailing operands, reserved
        // bytes, and truncated operands/escapes poison it instead
        // of keeping the entries parsed so far.
        assert_eq!(parse_dict(&[139, 17]), vec![(17, vec![0.0])], "dict pin");
        for bad in [
            &[139u8, 17, 139][..],     // trailing operand
            &[139, 17, 22][..],        // reserved byte after entry
            &[139, 17, 28, 0][..],     // truncated i16 operand
            &[139, 17, 12][..],        // truncated escape operator
            &[30, 0x1B, 0xFF, 17][..], // malformed real (proof40)
        ] {
            assert!(parse_dict(bad).is_empty(), "dict judged whole: {bad:?}");
        }
        // INDEX offsets are 1-based from the first data byte: a
        // first offset past 1 gaps/shifts every object.
        assert!(parse_index(&[0, 1, 1, 1, 2, 14], 0).is_ok(), "index pin");
        assert!(
            parse_index(&[0, 1, 1, 2, 3, 99, 14], 0).is_err(),
            "first offset != 1"
        );
        // Exactly one Name and one Top DICT object.
        assert!(
            Cff::parse(&minimal_cff(&[b"F"], &[b""])).is_ok(),
            "minimal pin"
        );
        assert!(Cff::parse(&minimal_cff(&[], &[b""])).is_err(), "no Name");
        assert!(
            Cff::parse(&minimal_cff(&[b"F", b"G"], &[b""])).is_err(),
            "two Names"
        );
        assert!(
            Cff::parse(&minimal_cff(&[b"F"], &[b"", b""])).is_err(),
            "two Top DICTs"
        );
    }
}

#[cfg(test)]
mod proof159_tests {
    use super::*;

    fn index(objects: &[&[u8]]) -> Vec<u8> {
        let mut out = (objects.len() as u16).to_be_bytes().to_vec();
        if objects.is_empty() {
            return out;
        }
        out.push(1);
        let mut at = 1u8;
        out.push(at);
        for obj in objects {
            at += obj.len() as u8;
            out.push(at);
        }
        for obj in objects {
            out.extend_from_slice(obj);
        }
        out
    }

    fn i32_op(value: i32, op: &[u8]) -> Vec<u8> {
        let mut d = vec![29u8];
        d.extend_from_slice(&value.to_be_bytes());
        d.extend_from_slice(op);
        d
    }

    /// CFF with a caller-built Top DICT. `top` receives the offsets
    /// of the CharStrings INDEX and of a trailing FDArray INDEX
    /// (one empty Font DICT), both placed after the Global Subr
    /// INDEX; the FDSelect bytes follow the FDArray.
    fn build_cff(header: [u8; 4], name: &[u8], top: impl Fn(i32, i32, i32) -> Vec<u8>) -> Vec<u8> {
        let assemble = |cs: i32, fd: i32, sel: i32| {
            let mut data = header.to_vec();
            data.extend(index(&[name]));
            data.extend(index(&[&top(cs, fd, sel)]));
            data.extend(index(&[]));
            data.extend(index(&[]));
            data
        };
        let probe = assemble(0, 0, 0);
        let cs_at = probe.len() as i32;
        let fd_at = cs_at + index(&[&[14u8]]).len() as i32;
        let sel_at = fd_at + index(&[&[]]).len() as i32;
        let mut data = assemble(cs_at, fd_at, sel_at);
        data.extend(index(&[&[14u8]]));
        data.extend(index(&[&[]]));
        data.extend_from_slice(&[0, 0]); // FDSelect format 0, glyph 0 -> FD 0
        data
    }

    #[test]
    fn proof159_cff_dict_dup_and_fd_fallback_refused() {
        // A duplicate DICT operator poisons the DICT whole; the
        // first entry must not win into a different table.
        assert_eq!(parse_dict(&[139, 17]), vec![(17, vec![0.0])], "dict pin");
        assert!(
            parse_dict(&[139, 17, 140, 17]).is_empty(),
            "duplicate operator"
        );
        assert!(
            parse_dict(&[139, 12, 30, 140, 12, 30]).is_empty(),
            "duplicate two-byte operator"
        );
        // DICT operands keep i32 precision: 2^24+1 must not round
        // to a different offset.
        assert_eq!(
            dict_offset(&[(17, vec![16_777_217.0])], 17, 20_000_000),
            Some(16_777_217),
            "operand precision"
        );
        let header = [1u8, 0, 4, 4];
        // Pin: CharStrings only, and CharStrings + FDArray +
        // FDSelect, both parse.
        assert!(
            Cff::parse(&build_cff(header, b"F", |cs, _, _| i32_op(cs, &[17]))).is_ok(),
            "name-keyed pin"
        );
        assert!(
            Cff::parse(&build_cff(header, b"F", |cs, fd, sel| {
                let mut d = i32_op(cs, &[17]);
                d.extend(i32_op(fd, &[12, 36]));
                d.extend(i32_op(sel, &[12, 37]));
                d
            }))
            .is_ok(),
            "CID pin"
        );
        // A present-but-duplicate/malformed FDArray or FDSelect
        // operator is malformed, never a silent fall back to
        // name-keyed / FD 0 rendering.
        for (label, data) in [
            (
                "duplicate FDArray",
                build_cff(header, b"F", |cs, fd, _| {
                    let mut d = i32_op(cs, &[17]);
                    d.extend(i32_op(fd, &[12, 36]));
                    d.extend(i32_op(fd, &[12, 36]));
                    d
                }),
            ),
            (
                "fractional FDArray",
                build_cff(header, b"F", |cs, _, _| {
                    let mut d = i32_op(cs, &[17]);
                    d.extend_from_slice(&[30, 0x1A, 0x5F, 12, 36]); // real 1.5
                    d
                }),
            ),
            (
                "FDSelect without FDArray",
                build_cff(header, b"F", |cs, _, sel| {
                    let mut d = i32_op(cs, &[17]);
                    d.extend(i32_op(sel, &[12, 37]));
                    d
                }),
            ),
            (
                "duplicate FDSelect",
                build_cff(header, b"F", |cs, fd, sel| {
                    let mut d = i32_op(cs, &[17]);
                    d.extend(i32_op(fd, &[12, 36]));
                    d.extend(i32_op(sel, &[12, 37]));
                    d.extend(i32_op(sel, &[12, 37]));
                    d
                }),
            ),
            (
                "CharStrings aliasing Name INDEX",
                build_cff(header, b"F", |_, _, _| i32_op(4, &[17])),
            ),
            (
                "empty Name",
                build_cff(header, b"", |cs, _, _| i32_op(cs, &[17])),
            ),
            (
                "header offSize 0",
                build_cff([1, 0, 4, 0], b"F", |cs, _, _| i32_op(cs, &[17])),
            ),
            (
                "header offSize 5",
                build_cff([1, 0, 4, 5], b"F", |cs, _, _| i32_op(cs, &[17])),
            ),
        ] {
            assert!(Cff::parse(&data).is_err(), "{label}");
        }
    }
}
