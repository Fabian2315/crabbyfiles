//! Variable fonts (OpenType Font Variations, std only).
//!
//! Implemented:
//! - `fvar`: variation axes (tag, min/default/max, name) and named
//!   instances, with names resolved through the `name` table.
//! - `avar`: axis value segment maps applied during normalization.
//! - Coordinate normalization (user units -> -1..=1 with avar).
//! - `HVAR`: advance-width deltas via the item variation store
//!   (regions, delta sets, delta-set index maps formats 0/1).
//! - `gvar`: per-glyph tuple variations — shared/embedded peak tuples,
//!   intermediate tuples, packed point numbers, packed deltas — applied
//!   to simple-glyph outlines with IUP (interpolate-untouched-points)
//!   for points a tuple does not touch.
//!
//! Honest limits: composite glyphs apply deltas by flattened point index
//! (component transforms are not re-derived, and phantom-point deltas
//! only affect advances through HVAR, not outline position); `VVAR`,
//! `MVAR`, `STAT` and variation selectors (`cvar`) are not read; CFF2
//! fonts are rejected earlier as CFF-flavored. No variable font ships
//! with the test VM, so tests use a synthetic variable font built
//! byte-by-byte in the test module.

use crate::font::{Font, GlyphId, Outline};

fn u16be(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
fn i16be(d: &[u8], o: usize) -> Option<i16> {
    u16be(d, o).map(|v| v as i16)
}
fn u32be(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn f2dot14(d: &[u8], o: usize) -> Option<f32> {
    i16be(d, o).map(|v| v as f32 / 16384.0)
}
fn fixed(d: &[u8], o: usize) -> Option<f32> {
    u32be(d, o).map(|v| v as i32 as f32 / 65536.0)
}

/// One variation axis from `fvar` (e.g. `wght` 100..900, default 400).
#[derive(Debug, Clone, PartialEq)]
pub struct VariationAxis {
    pub tag: [u8; 4],
    pub min: f32,
    pub default: f32,
    pub max: f32,
    /// Name ID for the axis name (resolve with `Font::name_string`).
    pub name_id: u16,
    /// Resolved axis name, if the font provides one.
    pub name: Option<String>,
    /// avar segment map: (from, to) normalized coordinate pairs.
    avar: Vec<(f32, f32)>,
}

impl VariationAxis {
    pub fn tag_str(&self) -> String {
        String::from_utf8_lossy(&self.tag).into_owned()
    }
    /// Normalize a user coordinate to -1..=1 (with avar applied).
    pub fn normalize(&self, value: f32) -> f32 {
        // Hostile axis (min>max, NaN bounds) or NaN coordinate:
        // f32::clamp panics on inverted/NaN bounds, so sanitize.
        if !value.is_finite()
            || !self.min.is_finite()
            || !self.max.is_finite()
            || !self.default.is_finite()
            || self.min > self.max
            || self.default < self.min
            || self.default > self.max
        {
            return 0.0;
        }
        let v = value.clamp(self.min, self.max);
        let n = if v < self.default {
            if self.default > self.min {
                (v - self.default) / (self.default - self.min)
            } else {
                0.0
            }
        } else if v > self.default {
            if self.max > self.default {
                (v - self.default) / (self.max - self.default)
            } else {
                0.0
            }
        } else {
            0.0
        };
        apply_avar(&self.avar, n.clamp(-1.0, 1.0))
    }
}

/// Spec-shaped avar map: (-1,-1), (0,0) and (1,1) pairs present,
/// `from` strictly increasing, `to` non-decreasing, all in range.
fn avar_map_valid(map: &[(f32, f32)]) -> bool {
    map.len() >= 3
        && map.first() == Some(&(-1.0, -1.0))
        && map.last() == Some(&(1.0, 1.0))
        && map.contains(&(0.0, 0.0))
        && map.iter().all(|&(f, t)| {
            f.is_finite() && t.is_finite() && (-1.0..=1.0).contains(&f) && (-1.0..=1.0).contains(&t)
        })
        && map.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1)
}

fn apply_avar(map: &[(f32, f32)], n: f32) -> f32 {
    if !avar_map_valid(map) || !n.is_finite() {
        return if n.is_finite() { n } else { 0.0 };
    }
    for w in map.windows(2) {
        let (x0, y0) = w[0];
        let (x1, y1) = w[1];
        if n >= x0 && n <= x1 {
            if (x1 - x0).abs() < f32::EPSILON {
                return y0;
            }
            let v = y0 + (y1 - y0) * (n - x0) / (x1 - x0);
            return if v.is_finite() { v.clamp(-1.0, 1.0) } else { n };
        }
    }
    n
}

/// A named instance from `fvar` (e.g. "Bold" at wght=700).
#[derive(Debug, Clone, PartialEq)]
pub struct NamedInstance {
    pub name_id: u16,
    pub name: Option<String>,
    /// User coordinates, one per axis.
    pub coordinates: Vec<f32>,
    pub post_script_name_id: Option<u16>,
}

/// Parsed variable-font data for a font (`fvar` + `avar`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VariableInfo {
    pub axes: Vec<VariationAxis>,
    pub instances: Vec<NamedInstance>,
}

impl VariableInfo {
    /// Normalize user coordinates (missing axes use their default).
    pub fn normalize(&self, user: &[f32]) -> Vec<f32> {
        self.axes
            .iter()
            .enumerate()
            .map(|(i, axis)| axis.normalize(user.get(i).copied().unwrap_or(axis.default)))
            .collect()
    }
    pub fn axis(&self, tag: &[u8; 4]) -> Option<&VariationAxis> {
        self.axes.iter().find(|a| &a.tag == tag)
    }
}

/// Scalar for one axis of a region/tuple: 0 outside [start,end], ramps
/// to 1 at peak. A peak of 0 means the axis does not participate
/// (neutral scalar 1). A malformed region (inverted ordering, sign
/// crossing, values outside -1..=1) contributes no delta at all —
/// it must not silently apply the full delta.
fn axis_scalar(coord: f32, start: f32, peak: f32, end: f32) -> f32 {
    if !coord.is_finite() || !start.is_finite() || !peak.is_finite() || !end.is_finite() {
        return 0.0;
    }
    if peak == 0.0 {
        return 1.0;
    }
    if start > peak
        || peak > end
        || (peak > 0.0 && start < 0.0)
        || (peak < 0.0 && end > 0.0)
        || !(-1.0..=1.0).contains(&start)
        || !(-1.0..=1.0).contains(&peak)
        || !(-1.0..=1.0).contains(&end)
    {
        return 0.0;
    }
    if coord < start || coord > end {
        0.0
    } else if coord < peak {
        if peak == start {
            1.0
        } else {
            (coord - start) / (peak - start)
        }
    } else if coord > peak {
        if end == peak {
            1.0
        } else {
            (end - coord) / (end - peak)
        }
    } else {
        1.0
    }
}

// ---------- Item variation store (HVAR) ----------

struct RegionAxis {
    start: f32,
    peak: f32,
    end: f32,
}

struct ItemVariationData {
    short_delta_count: usize,
    region_indices: Vec<usize>,
    /// delta sets: item_count rows of region_indices.len() values.
    deltas: Vec<Vec<i32>>,
}

struct ItemVariationStore {
    regions: Vec<Vec<RegionAxis>>,
    data: Vec<ItemVariationData>,
}

fn parse_item_variation_store(d: &[u8], off: usize) -> Option<ItemVariationStore> {
    // format(2) regionListOffset(4) dataCount(2) dataOffsets[]
    let region_list = off + u32be(d, off + 2)? as usize;
    let data_count = u16be(d, off + 6)? as usize;
    // VariationRegionList: axisCount(2) regionCount(2) regions[]
    let axis_count = u16be(d, region_list)? as usize;
    let region_count = u16be(d, region_list + 2)? as usize;
    if axis_count > 64
        || region_count > 4096
        || data_count > 4096
        || region_count
            .checked_mul(axis_count)
            .map_or(true, |n| n > 262_144)
    {
        return None;
    }
    let mut regions = Vec::with_capacity(region_count);
    for r in 0..region_count {
        let base = region_list + 4 + r * axis_count * 6;
        let mut axes = Vec::with_capacity(axis_count);
        for a in 0..axis_count {
            let rec = base + a * 6;
            axes.push(RegionAxis {
                start: f2dot14(d, rec)?,
                peak: f2dot14(d, rec + 2)?,
                end: f2dot14(d, rec + 4)?,
            });
        }
        regions.push(axes);
    }
    let mut data = Vec::with_capacity(data_count);
    for i in 0..data_count {
        let sub = off + u32be(d, off + 8 + i * 4)? as usize;
        let item_count = u16be(d, sub)? as usize;
        let short_delta_count = u16be(d, sub + 2)? as usize;
        let region_index_count = u16be(d, sub + 4)? as usize;
        if item_count > 65_536
            || region_index_count > 4096
            || short_delta_count > region_index_count
            || item_count
                .checked_mul(region_index_count)
                .map_or(true, |n| n > 4_194_304)
        {
            return None;
        }
        let mut region_indices = Vec::with_capacity(region_index_count);
        for j in 0..region_index_count {
            region_indices.push(u16be(d, sub + 6 + j * 2)? as usize);
        }
        let mut pos = sub + 6 + region_index_count * 2;
        let mut deltas = Vec::with_capacity(item_count);
        for _ in 0..item_count {
            let mut row = Vec::with_capacity(region_index_count);
            for j in 0..region_index_count {
                if j < short_delta_count {
                    row.push(i16be(d, pos)? as i32);
                    pos += 2;
                } else {
                    row.push(*d.get(pos)? as i8 as i32);
                    pos += 1;
                }
            }
            deltas.push(row);
        }
        data.push(ItemVariationData {
            short_delta_count,
            region_indices,
            deltas,
        });
    }
    Some(ItemVariationStore { regions, data })
}

impl ItemVariationStore {
    fn delta(&self, outer: usize, inner: usize, coords: &[f32]) -> f32 {
        let Some(sub) = self.data.get(outer) else {
            return 0.0;
        };
        let Some(row) = sub.deltas.get(inner) else {
            return 0.0;
        };
        let _ = sub.short_delta_count;
        let mut sum = 0.0f32;
        for (j, &region_idx) in sub.region_indices.iter().enumerate() {
            let Some(region) = self.regions.get(region_idx) else {
                continue;
            };
            let mut scalar = 1.0f32;
            for (a, ra) in region.iter().enumerate() {
                let coord = coords.get(a).copied().unwrap_or(0.0);
                scalar *= axis_scalar(coord, ra.start, ra.peak, ra.end);
                if scalar == 0.0 {
                    break;
                }
            }
            sum += row.get(j).copied().unwrap_or(0) as f32 * scalar;
        }
        sum
    }
}

/// DeltaSetIndexMap: glyph -> (outer, inner) index into the store.
fn delta_set_index(d: &[u8], off: usize, glyph: GlyphId) -> Option<(usize, usize)> {
    let format = *d.get(off)?;
    let entry_format = *d.get(off + 1)?;
    if entry_format & 0xC0 != 0 {
        return None; // reserved bits
    }
    let inner_bits = (entry_format & 0x0F) as u32 + 1;
    let entry_size = ((entry_format >> 4) & 0x03) as usize + 1;
    let count = match format {
        0 => u16be(d, off + 2)? as usize,
        1 => u32be(d, off + 2)? as usize,
        _ => return None,
    };
    let header = if format == 0 { 4 } else { 6 };
    let idx = (glyph as usize).min(count.saturating_sub(1));
    if count == 0 {
        return None;
    }
    let pos = off + header + idx * entry_size;
    let mut value = 0u32;
    for k in 0..entry_size {
        value = (value << 8) | *d.get(pos + k)? as u32;
    }
    let inner = (value & ((1u32 << inner_bits) - 1)) as usize;
    let outer = (value >> inner_bits) as usize;
    Some((outer, inner))
}

// ---------- gvar ----------

/// Packed point numbers; `None` result means "all points".
fn parse_packed_points(
    d: &[u8],
    mut pos: usize,
    total_points: usize,
) -> Option<(Option<Vec<usize>>, usize)> {
    let first = *d.get(pos)?;
    pos += 1;
    if first == 0 {
        return Some((None, pos));
    }
    let count = if first & 0x80 != 0 {
        let second = *d.get(pos)? as usize;
        pos += 1;
        (((first & 0x7F) as usize) << 8) | second
    } else {
        first as usize
    };
    let mut points = Vec::with_capacity(count);
    let mut current = 0usize;
    while points.len() < count {
        let control = *d.get(pos)?;
        pos += 1;
        let run = (control & 0x7F) as usize + 1;
        let words = control & 0x80 != 0;
        for _ in 0..run {
            if points.len() >= count {
                break;
            }
            let delta = if words {
                let v = u16be(d, pos)? as usize;
                pos += 2;
                v
            } else {
                let v = *d.get(pos)? as usize;
                pos += 1;
                v
            };
            current += delta;
            if current < total_points {
                points.push(current);
            }
        }
    }
    Some((Some(points), pos))
}

/// Packed deltas: `count` values.
fn parse_packed_deltas(d: &[u8], mut pos: usize, count: usize) -> Option<(Vec<i32>, usize)> {
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let control = *d.get(pos)?;
        pos += 1;
        let run = (control & 0x3F) as usize + 1;
        if control & 0x80 != 0 {
            // Zero run.
            for _ in 0..run {
                if out.len() < count {
                    out.push(0);
                }
            }
        } else if control & 0x40 != 0 {
            for _ in 0..run {
                if out.len() < count {
                    out.push(i16be(d, pos)? as i32);
                }
                pos += 2;
            }
        } else {
            for _ in 0..run {
                if out.len() < count {
                    out.push(*d.get(pos)? as i8 as i32);
                }
                pos += 1;
            }
        }
    }
    Some((out, pos))
}

impl Font {
    /// True if this is a variable font (`fvar` present).
    pub fn is_variable(&self) -> bool {
        self.has_table(b"fvar")
    }

    /// Parsed `fvar` axes/instances (+ `avar` maps), if variable.
    pub fn variable_info(&self) -> Option<VariableInfo> {
        let fvar = self.table_data(b"fvar")?;
        // major(2) minor(2) axesArrayOffset(2) reserved(2) axisCount(2)
        // axisSize(2) instanceCount(2) instanceSize(2)
        if u16be(fvar, 0)? != 1 {
            return None; // fvar major version
        }
        let axes_off = u16be(fvar, 4)? as usize;
        let axis_count = u16be(fvar, 8)? as usize;
        let axis_size = u16be(fvar, 10)? as usize;
        let instance_count = u16be(fvar, 12)? as usize;
        let instance_size = u16be(fvar, 14)? as usize;
        if axes_off < 16
            || axis_size < 20
            || axis_count == 0
            || axis_count > 64
            || instance_count > 4096
            || (instance_count > 0
                && instance_size != 4 + axis_count * 4
                && instance_size != 6 + axis_count * 4)
        {
            return None;
        }
        // avar segment maps, one per axis. A present-but-malformed
        // avar (wrong version/axis count, truncated or non-spec
        // map) refuses the whole info rather than silently
        // applying a partial map to some axes.
        let mut avar_maps: Vec<Vec<(f32, f32)>> = vec![Vec::new(); axis_count];
        if let Some(avar) = self.table_data(b"avar") {
            if u16be(avar, 0)? != 1
                || u16be(avar, 4)? != 0
                || u16be(avar, 6)? as usize != axis_count
            {
                return None;
            }
            let mut pos = 8usize;
            for map in avar_maps.iter_mut() {
                let pairs = u16be(avar, pos)? as usize;
                if pairs > 1024 {
                    return None;
                }
                pos += 2;
                for _ in 0..pairs {
                    map.push((f2dot14(avar, pos)?, f2dot14(avar, pos + 2)?));
                    pos += 4;
                }
                if !avar_map_valid(map) {
                    return None;
                }
            }
        }
        let mut axes: Vec<VariationAxis> = Vec::with_capacity(axis_count);
        for i in 0..axis_count {
            let rec = axes_off + i * axis_size;
            let tag: [u8; 4] = fvar.get(rec..rec + 4)?.try_into().ok()?;
            // Tags are printable ASCII, unique per font; flags only
            // define HIDDEN_AXIS (0x0001).
            if !tag.iter().all(|b| (0x20..=0x7E).contains(b))
                || tag.iter().all(|&b| b == b' ')
                || axes.iter().any(|a: &VariationAxis| a.tag == tag)
                || u16be(fvar, rec + 16)? & !0x0001 != 0
            {
                return None;
            }
            let (min, default, max) = (
                fixed(fvar, rec + 4)?,
                fixed(fvar, rec + 8)?,
                fixed(fvar, rec + 12)?,
            );
            if !(min < max && min <= default && default <= max) {
                return None;
            }
            let name_id = u16be(fvar, rec + 18)?;
            axes.push(VariationAxis {
                tag,
                min,
                default,
                max,
                name_id,
                name: self.name_string(name_id),
                avar: avar_maps.get(i).cloned().unwrap_or_default(),
            });
        }
        let mut instances = Vec::with_capacity(instance_count);
        let inst_off = axes_off + axis_count * axis_size;
        for i in 0..instance_count {
            let rec = inst_off + i * instance_size;
            let name_id = u16be(fvar, rec)?;
            let mut coordinates = Vec::with_capacity(axis_count);
            for a in 0..axis_count {
                let coord = fixed(fvar, rec + 4 + a * 4)?;
                // Named-instance coordinates live inside the axis
                // range; outside it the instance names a position
                // the font cannot take.
                if coord < axes[a].min || coord > axes[a].max {
                    return None;
                }
                coordinates.push(coord);
            }
            let ps_off = rec + 4 + axis_count * 4;
            let post_script_name_id = if instance_size >= 4 + axis_count * 4 + 2 {
                Some(u16be(fvar, ps_off)?)
            } else {
                None
            };
            instances.push(NamedInstance {
                name_id,
                name: self.name_string(name_id),
                coordinates,
                post_script_name_id,
            });
        }
        Some(VariableInfo { axes, instances })
    }

    /// Advance width at normalized variation coordinates (`HVAR` delta
    /// added to the default advance). Without HVAR, the default advance.
    pub fn advance_varied(&self, glyph: GlyphId, normalized: &[f32]) -> f32 {
        let base = self.advance(glyph);
        let Some(hvar) = self.table_data(b"HVAR") else {
            return base;
        };
        // major(2) minor(2) storeOffset(4) advanceMappingOffset(4) ...
        let Some(store_off) = u32be(hvar, 4).map(|v| v as usize) else {
            return base;
        };
        let Some(store) = parse_item_variation_store(hvar, store_off) else {
            return base;
        };
        let mapping_off = u32be(hvar, 8).unwrap_or(0) as usize;
        let (outer, inner) = if mapping_off == 0 {
            (0, glyph as usize)
        } else {
            match delta_set_index(hvar, mapping_off, glyph) {
                Some(pair) => pair,
                None => return base,
            }
        };
        let varied = base + store.delta(outer, inner, normalized);
        if varied.is_finite() {
            varied.max(0.0)
        } else {
            base
        }
    }

    /// Glyph outline at normalized variation coordinates (`gvar` deltas
    /// with IUP). Falls back to the default outline when the font or
    /// glyph has no variation data.
    pub fn outline_varied(&self, glyph: GlyphId, normalized: &[f32]) -> Outline {
        let mut outline = self.outline(glyph);
        let Some(gvar) = self.table_data(b"gvar") else {
            return outline;
        };
        let total_points: usize = outline.contours.iter().map(|c| c.points.len()).sum();
        if total_points == 0 {
            return outline;
        }
        // gvar header: major(2) minor(2) axisCount(2) sharedTupleCount(2)
        // sharedTuplesOffset(4) glyphCount(2) flags(2) offsets[]
        let (
            Some(axis_count),
            Some(shared_count),
            Some(shared_off),
            Some(glyph_count),
            Some(flags),
        ) = (
            u16be(gvar, 4).map(|v| v as usize),
            u16be(gvar, 6).map(|v| v as usize),
            u32be(gvar, 8).map(|v| v as usize),
            u16be(gvar, 12).map(|v| v as usize),
            u16be(gvar, 14),
        )
        else {
            return outline;
        };
        if glyph as usize >= glyph_count || axis_count > 64 || shared_count > 4096 {
            return outline;
        }
        let long_offsets = flags & 1 != 0;
        let offsets_base = 16usize;
        let glyph_off = |g: usize| -> Option<usize> {
            if long_offsets {
                u32be(gvar, offsets_base + g * 4).map(|v| v as usize)
            } else {
                u16be(gvar, offsets_base + g * 2).map(|v| v as usize * 2)
            }
        };
        let (Some(start), Some(end)) = (glyph_off(glyph as usize), glyph_off(glyph as usize + 1))
        else {
            return outline;
        };
        if start >= end || end > gvar.len() {
            return outline;
        }
        let data = &gvar[start..end];
        // TupleVariationHeader list.
        let Some(tuple_count_raw) = u16be(data, 0) else {
            return outline;
        };
        let shared_points = tuple_count_raw & 0x8000 != 0;
        let tuple_count = (tuple_count_raw & 0x0FFF) as usize;
        if tuple_count > 256 {
            return outline;
        }
        let Some(data_offset) = u16be(data, 2).map(|v| v as usize) else {
            return outline;
        };
        // Parse headers, remembering each tuple's peak/intermediate and
        // serialized size; serialized data follows at data_offset.
        struct Tuple {
            peak: Vec<f32>,
            intermediate: Option<(Vec<f32>, Vec<f32>)>,
            private_points: bool,
            size: usize,
        }
        let mut tuples = Vec::with_capacity(tuple_count);
        let mut pos = 4usize;
        for _ in 0..tuple_count {
            let (Some(size), Some(tuple_index)) =
                (u16be(data, pos).map(|v| v as usize), u16be(data, pos + 2))
            else {
                return outline;
            };
            pos += 4;
            let peak = if tuple_index & 0x8000 != 0 {
                let mut peak = Vec::with_capacity(axis_count);
                for a in 0..axis_count {
                    peak.push(f2dot14(data, pos + a * 2).unwrap_or(0.0));
                }
                pos += axis_count * 2;
                peak
            } else {
                let idx = (tuple_index & 0x0FFF) as usize;
                if idx >= shared_count {
                    return outline;
                }
                let base = shared_off + idx * axis_count * 2;
                (0..axis_count)
                    .map(|a| f2dot14(gvar, base + a * 2).unwrap_or(0.0))
                    .collect()
            };
            let intermediate = if tuple_index & 0x4000 != 0 {
                let mut lo = Vec::with_capacity(axis_count);
                let mut hi = Vec::with_capacity(axis_count);
                for a in 0..axis_count {
                    lo.push(f2dot14(data, pos + a * 2).unwrap_or(0.0));
                }
                pos += axis_count * 2;
                for a in 0..axis_count {
                    hi.push(f2dot14(data, pos + a * 2).unwrap_or(0.0));
                }
                pos += axis_count * 2;
                Some((lo, hi))
            } else {
                None
            };
            tuples.push(Tuple {
                peak,
                intermediate,
                private_points: tuple_index & 0x2000 != 0,
                size,
            });
        }
        // Serialized variation data. Point numbers refer to outline
        // points plus 4 phantom points; we track outline points only.
        let phantom = 4usize;
        let mut deltas = vec![(0.0f32, 0.0f32); total_points];
        let mut data_pos = data_offset;
        let mut shared: Option<Option<Vec<usize>>> = None;
        if shared_points {
            match parse_packed_points(data, data_pos, total_points + phantom) {
                Some((points, next)) => {
                    shared = Some(points);
                    data_pos = next;
                }
                None => return outline,
            }
        }
        for tuple in &tuples {
            let tuple_end = data_pos + tuple.size;
            if tuple_end > data.len() {
                return outline;
            }
            // Scalar from peak/intermediate per axis.
            let mut scalar = 1.0f32;
            for a in 0..axis_count {
                let coord = normalized.get(a).copied().unwrap_or(0.0);
                let peak = tuple.peak.get(a).copied().unwrap_or(0.0);
                let (start, end) = match &tuple.intermediate {
                    Some((lo, hi)) => (
                        lo.get(a).copied().unwrap_or(0.0),
                        hi.get(a).copied().unwrap_or(0.0),
                    ),
                    None => {
                        if peak > 0.0 {
                            (0.0, peak)
                        } else {
                            (peak, 0.0)
                        }
                    }
                };
                scalar *= axis_scalar(coord, start, peak, end);
                if scalar == 0.0 {
                    break;
                }
            }
            if scalar != 0.0 {
                let mut p = data_pos;
                let points = if tuple.private_points {
                    match parse_packed_points(data, p, total_points + phantom) {
                        Some((points, next)) => {
                            p = next;
                            points
                        }
                        None => return outline,
                    }
                } else {
                    shared.clone().flatten()
                };
                let count = points
                    .as_ref()
                    .map(|v| v.len())
                    .unwrap_or(total_points + phantom);
                let Some((xs, next)) = parse_packed_deltas(data, p, count) else {
                    return outline;
                };
                let Some((ys, _)) = parse_packed_deltas(data, next, count) else {
                    return outline;
                };
                // Touched points for this tuple (for IUP).
                let mut touched = vec![false; total_points];
                let mut tuple_deltas = vec![(0.0f32, 0.0f32); total_points];
                for k in 0..count {
                    let point_idx = points.as_ref().map(|v| v[k]).unwrap_or(k);
                    if point_idx < total_points {
                        touched[point_idx] = true;
                        tuple_deltas[point_idx] = (xs[k] as f32 * scalar, ys[k] as f32 * scalar);
                    }
                }
                apply_iup(&outline, &touched, &mut tuple_deltas);
                for i in 0..total_points {
                    deltas[i].0 += tuple_deltas[i].0;
                    deltas[i].1 += tuple_deltas[i].1;
                }
            }
            data_pos = tuple_end;
        }
        let mut idx = 0;
        for contour in outline.contours.iter_mut() {
            for point in contour.points.iter_mut() {
                point.x += deltas[idx].0;
                point.y += deltas[idx].1;
                idx += 1;
            }
        }
        outline
    }
}

/// Interpolate deltas for untouched points within each contour from the
/// nearest touched neighbours (OpenType IUP), per axis independently.
fn apply_iup(outline: &Outline, touched: &[bool], deltas: &mut [(f32, f32)]) {
    let mut base = 0usize;
    for contour in &outline.contours {
        let n = contour.points.len();
        if n == 0 {
            continue;
        }
        let touched_idx: Vec<usize> = (0..n).filter(|&i| touched[base + i]).collect();
        if !touched_idx.is_empty() && touched_idx.len() < n {
            for axis in 0..2 {
                let coord = |i: usize| {
                    if axis == 0 {
                        contour.points[i].x
                    } else {
                        contour.points[i].y
                    }
                };
                let delta = |i: usize, deltas: &[(f32, f32)]| {
                    if axis == 0 {
                        deltas[base + i].0
                    } else {
                        deltas[base + i].1
                    }
                };
                for i in 0..n {
                    if touched[base + i] {
                        continue;
                    }
                    // Previous and next touched points (wrapping).
                    let prev = touched_idx
                        .iter()
                        .rev()
                        .find(|&&t| t < i)
                        .copied()
                        .unwrap_or(*touched_idx.last().unwrap());
                    let next = touched_idx
                        .iter()
                        .find(|&&t| t > i)
                        .copied()
                        .unwrap_or(touched_idx[0]);
                    let (c, c_prev, c_next) = (coord(i), coord(prev), coord(next));
                    let (d_prev, d_next) = (delta(prev, deltas), delta(next, deltas));
                    let value = if (c_prev - c_next).abs() < f32::EPSILON {
                        if (d_prev - d_next).abs() < f32::EPSILON {
                            d_prev
                        } else {
                            0.0
                        }
                    } else if c <= c_prev.min(c_next) {
                        if c_prev < c_next {
                            d_prev
                        } else {
                            d_next
                        }
                    } else if c >= c_prev.max(c_next) {
                        if c_prev > c_next {
                            d_prev
                        } else {
                            d_next
                        }
                    } else {
                        let t = (c - c_prev) / (c_next - c_prev);
                        d_prev + t * (d_next - d_prev)
                    };
                    if axis == 0 {
                        deltas[base + i].0 = value;
                    } else {
                        deltas[base + i].1 = value;
                    }
                }
            }
        }
        base += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic variable font byte-by-byte: one glyph 'A'
    /// (triangle), wght axis 100..900 default 400, avar remap, HVAR
    /// advance delta +100 at wght peak, gvar tuple moving point 0 by
    /// (+50, 0) at peak with IUP for the rest.
    fn synthetic_variable_font() -> Vec<u8> {
        fn be16(v: u16) -> [u8; 2] {
            v.to_be_bytes()
        }
        fn be32(v: u32) -> [u8; 4] {
            v.to_be_bytes()
        }
        fn fixed(v: f32) -> [u8; 4] {
            ((v * 65536.0) as i32).to_be_bytes()
        }
        fn f2(v: f32) -> [u8; 2] {
            ((v * 16384.0) as i16).to_be_bytes()
        }
        let mut tables: Vec<(&[u8; 4], Vec<u8>)> = Vec::new();
        // head: unitsPerEm 1000 at +18, indexToLocFormat 0 at +50.
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&be16(1000));
        tables.push((b"head", head));
        // hhea: ascender/descender, numberOfHMetrics=2 at +34.
        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&be16(800));
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&be16(2));
        tables.push((b"hhea", hhea));
        // maxp: numGlyphs=2 at +4.
        let mut maxp = vec![0u8; 32];
        maxp[0..4].copy_from_slice(&be32(0x00010000));
        maxp[4..6].copy_from_slice(&be16(2));
        tables.push((b"maxp", maxp));
        // hmtx: glyph0 advance 500, glyph1 advance 600.
        let mut hmtx = Vec::new();
        hmtx.extend_from_slice(&be16(500));
        hmtx.extend_from_slice(&be16(0));
        hmtx.extend_from_slice(&be16(600));
        hmtx.extend_from_slice(&be16(0));
        tables.push((b"hmtx", hmtx));
        // glyf: glyph0 empty; glyph1 triangle (0,0) (500,0) (250,700).
        let mut glyph = Vec::new();
        glyph.extend_from_slice(&be16(1)); // contours
        glyph.extend_from_slice(&be16(0));
        glyph.extend_from_slice(&be16(0));
        glyph.extend_from_slice(&be16(500));
        glyph.extend_from_slice(&be16(700));
        glyph.extend_from_slice(&be16(2)); // endPts[0]
        glyph.extend_from_slice(&be16(0)); // instruction length
        glyph.extend_from_slice(&[0x01, 0x01, 0x01]); // on-curve flags
                                                      // x deltas: 0, +500, -250 ; y deltas: 0, 0, +700 (i16 form)
        for v in [0i16, 500, -250] {
            glyph.extend_from_slice(&v.to_be_bytes());
        }
        for v in [0i16, 0, 700] {
            glyph.extend_from_slice(&v.to_be_bytes());
        }
        if glyph.len() % 2 == 1 {
            glyph.push(0);
        }
        tables.push((b"glyf", glyph.clone()));
        // loca (short): glyph0 empty at 0, glyph1 0..len.
        let mut loca = Vec::new();
        loca.extend_from_slice(&be16(0));
        loca.extend_from_slice(&be16(0));
        loca.extend_from_slice(&be16((glyph.len() / 2) as u16));
        tables.push((b"loca", loca));
        // cmap format 4: 'A'(0x41) -> glyph 1, terminator segment.
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&be16(0)); // version
        cmap.extend_from_slice(&be16(1)); // numTables
        cmap.extend_from_slice(&be16(3)); // platform
        cmap.extend_from_slice(&be16(1)); // encoding
        cmap.extend_from_slice(&be32(12)); // offset
        let sub_start = cmap.len();
        cmap.extend_from_slice(&be16(4)); // format
        cmap.extend_from_slice(&be16(0)); // length (patched below)
        cmap.extend_from_slice(&be16(0)); // language
        cmap.extend_from_slice(&be16(4)); // segCountX2
        cmap.extend_from_slice(&be16(4)); // searchRange
        cmap.extend_from_slice(&be16(1)); // entrySelector
        cmap.extend_from_slice(&be16(0)); // rangeShift
        cmap.extend_from_slice(&be16(0x41)); // endCode[0]
        cmap.extend_from_slice(&be16(0xFFFF)); // endCode[1]
        cmap.extend_from_slice(&be16(0)); // reservedPad
        cmap.extend_from_slice(&be16(0x41)); // startCode[0]
        cmap.extend_from_slice(&be16(0xFFFF)); // startCode[1]
        cmap.extend_from_slice(&((-0x40i16).to_be_bytes())); // idDelta[0]: 0x41-0x40=1
        cmap.extend_from_slice(&be16(1)); // idDelta[1]
        cmap.extend_from_slice(&be16(0)); // idRangeOffset[0]
        cmap.extend_from_slice(&be16(0)); // idRangeOffset[1]
        let sub_len = (cmap.len() - sub_start) as u16;
        cmap[sub_start + 2..sub_start + 4].copy_from_slice(&be16(sub_len));
        tables.push((b"cmap", cmap));
        // name: ID 1 "Synth", ID 256 "Weight", ID 257 "Bold" (UTF-16BE).
        let strings: [(u16, &str); 3] = [(1, "Synth"), (256, "Weight"), (257, "Bold")];
        let mut name = Vec::new();
        name.extend_from_slice(&be16(0));
        name.extend_from_slice(&be16(strings.len() as u16));
        name.extend_from_slice(&be16(6 + strings.len() as u16 * 12));
        let mut storage = Vec::new();
        for (id, text) in strings {
            let utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
            name.extend_from_slice(&be16(3));
            name.extend_from_slice(&be16(1));
            name.extend_from_slice(&be16(0x0409));
            name.extend_from_slice(&be16(id));
            name.extend_from_slice(&be16(utf16.len() as u16));
            name.extend_from_slice(&be16(storage.len() as u16));
            storage.extend_from_slice(&utf16);
        }
        name.extend_from_slice(&storage);
        tables.push((b"name", name));
        // fvar: wght 100/400/900, one instance Bold at 700.
        let mut fvar = Vec::new();
        fvar.extend_from_slice(&be16(1));
        fvar.extend_from_slice(&be16(0));
        fvar.extend_from_slice(&be16(16)); // axesArrayOffset
        fvar.extend_from_slice(&be16(2)); // reserved
        fvar.extend_from_slice(&be16(1)); // axisCount
        fvar.extend_from_slice(&be16(20)); // axisSize
        fvar.extend_from_slice(&be16(1)); // instanceCount
        fvar.extend_from_slice(&be16(10)); // instanceSize (4+4+2)
        fvar.extend_from_slice(b"wght");
        fvar.extend_from_slice(&fixed(100.0));
        fvar.extend_from_slice(&fixed(400.0));
        fvar.extend_from_slice(&fixed(900.0));
        fvar.extend_from_slice(&be16(0)); // flags
        fvar.extend_from_slice(&be16(256)); // axis name ID
        fvar.extend_from_slice(&be16(257)); // instance name ID
        fvar.extend_from_slice(&be16(0)); // flags
        fvar.extend_from_slice(&fixed(700.0));
        fvar.extend_from_slice(&be16(0)); // PS name ID
        tables.push((b"fvar", fvar));
        // avar: map 0.5 -> 0.25 (segment pairs -1,-1 0,0 0.5,0.25 1,1).
        let mut avar = Vec::new();
        avar.extend_from_slice(&be16(1));
        avar.extend_from_slice(&be16(0));
        avar.extend_from_slice(&be16(0));
        avar.extend_from_slice(&be16(1)); // axisCount
        avar.extend_from_slice(&be16(4)); // pairCount
        for (a, b) in [(-1.0, -1.0), (0.0, 0.0), (0.5, 0.25), (1.0, 1.0)] {
            avar.extend_from_slice(&f2(a));
            avar.extend_from_slice(&f2(b));
        }
        tables.push((b"avar", avar));
        // HVAR: store with 1 region (wght 0..1 peak 1), 1 data subtable,
        // 2 items: glyph0 delta 0, glyph1 delta +100. No mapping table.
        let mut store = Vec::new();
        store.extend_from_slice(&be16(1)); // format
        store.extend_from_slice(&be32(12)); // regionListOffset
        store.extend_from_slice(&be16(1)); // dataCount
        store.extend_from_slice(&be32(12 + 4 + 6)); // data[0] offset
                                                    // region list at 12: axisCount 1, regionCount 1, (0, 1, 1)
        store.extend_from_slice(&be16(1));
        store.extend_from_slice(&be16(1));
        store.extend_from_slice(&f2(0.0));
        store.extend_from_slice(&f2(1.0));
        store.extend_from_slice(&f2(1.0));
        // data subtable: itemCount 2, shortDeltaCount 1, regionIndexCount 1
        store.extend_from_slice(&be16(2));
        store.extend_from_slice(&be16(1));
        store.extend_from_slice(&be16(1));
        store.extend_from_slice(&be16(0)); // region index 0
        store.extend_from_slice(&0i16.to_be_bytes()); // glyph0 +0
        store.extend_from_slice(&100i16.to_be_bytes()); // glyph1 +100
        let mut hvar = Vec::new();
        hvar.extend_from_slice(&be16(1));
        hvar.extend_from_slice(&be16(0));
        hvar.extend_from_slice(&be32(20)); // store offset
        hvar.extend_from_slice(&be32(0)); // advance mapping: none
        hvar.extend_from_slice(&be32(0)); // lsb mapping
        hvar.extend_from_slice(&be32(0)); // rsb mapping
        hvar.extend_from_slice(&store);
        tables.push((b"HVAR", hvar));
        // gvar: 1 axis, 1 shared tuple (peak 1.0), glyph1 has 1 tuple
        // touching point 0 with delta (+50, 0).
        // Serialized: shared points? No: private points in tuple data.
        // tuple data: packed points [0] = 01 00 00 ; x deltas: 00 32 ;
        // y deltas: 00 00. (control 0x00 = run of 1 i8)
        let tuple_data: [u8; 7] = [0x01, 0x00, 0x00, 0x00, 50, 0x00, 0x00];
        let mut glyph_var = Vec::new();
        glyph_var.extend_from_slice(&be16(1)); // tupleCount, no shared points
        glyph_var.extend_from_slice(&be16(4 + 4)); // dataOffset (header+tuple header)
        glyph_var.extend_from_slice(&be16(tuple_data.len() as u16)); // size
        glyph_var.extend_from_slice(&be16(0x2000)); // private points, shared tuple 0
        glyph_var.extend_from_slice(&tuple_data);
        if glyph_var.len() % 2 == 1 {
            glyph_var.push(0);
        }
        let mut gvar = Vec::new();
        gvar.extend_from_slice(&be16(1));
        gvar.extend_from_slice(&be16(0));
        gvar.extend_from_slice(&be16(1)); // axisCount
        gvar.extend_from_slice(&be16(1)); // sharedTupleCount
        gvar.extend_from_slice(&be32(16 + 3 * 2)); // sharedTuplesOffset
        gvar.extend_from_slice(&be16(2)); // glyphCount
        gvar.extend_from_slice(&be16(0)); // flags: short offsets
        let data_base = 16 + 3 * 2 + 2; // header+offsets+shared tuple
        gvar.extend_from_slice(&be16((data_base / 2) as u16)); // glyph0 offset
        gvar.extend_from_slice(&be16((data_base / 2) as u16)); // glyph1 offset
        gvar.extend_from_slice(&be16(((data_base + glyph_var.len()) / 2) as u16));
        gvar.extend_from_slice(&f2(1.0)); // shared tuple peak
        gvar.extend_from_slice(&glyph_var);
        tables.push((b"gvar", gvar));

        // Assemble sfnt.
        tables.sort_by_key(|(tag, _)| **tag);
        let num = tables.len();
        let mut out = Vec::new();
        out.extend_from_slice(&be32(0x00010000));
        out.extend_from_slice(&be16(num as u16));
        out.extend_from_slice(&be16(0));
        out.extend_from_slice(&be16(0));
        out.extend_from_slice(&be16(0));
        let dir_start = out.len();
        out.resize(dir_start + num * 16, 0);
        for (i, (tag, data)) in tables.iter().enumerate() {
            if out.len() % 4 != 0 {
                out.resize(out.len() + (4 - out.len() % 4), 0);
            }
            let offset = out.len();
            out.extend_from_slice(data);
            let rec = dir_start + i * 16;
            out[rec..rec + 4].copy_from_slice(*tag);
            out[rec + 8..rec + 12].copy_from_slice(&be32(offset as u32));
            out[rec + 12..rec + 16].copy_from_slice(&be32(data.len() as u32));
        }
        out
    }

    #[test]
    fn synthetic_variable_font_end_to_end() {
        let font = Font::load(synthetic_variable_font()).expect("synthetic VF loads");
        assert!(font.is_variable());
        assert_eq!(font.family_name().as_deref(), Some("Synth"));
        assert_eq!(font.glyph_id('A'), 1);
        let info = font.variable_info().expect("fvar parses");
        assert_eq!(info.axes.len(), 1);
        let axis = &info.axes[0];
        assert_eq!(axis.tag_str(), "wght");
        assert_eq!((axis.min, axis.default, axis.max), (100.0, 400.0, 900.0));
        assert_eq!(axis.name.as_deref(), Some("Weight"));
        assert_eq!(info.instances.len(), 1);
        assert_eq!(info.instances[0].name.as_deref(), Some("Bold"));
        assert_eq!(info.instances[0].coordinates, vec![700.0]);
        // Normalization + avar: 650 is halfway 400..900 -> 0.5 -> avar 0.25.
        assert!((axis.normalize(900.0) - 1.0).abs() < 0.001);
        assert!((axis.normalize(400.0)).abs() < 0.001);
        assert!((axis.normalize(100.0) + 1.0).abs() < 0.001);
        assert!((axis.normalize(650.0) - 0.25).abs() < 0.01);
        // HVAR advance: 600 default, +100 at peak, +50 at coord 0.5.
        assert_eq!(font.advance_varied(1, &[0.0]), 600.0);
        assert_eq!(font.advance_varied(1, &[1.0]), 700.0);
        assert_eq!(font.advance_varied(1, &[0.5]), 650.0);
        // gvar outline: point 0 moves +50x at peak; IUP shifts others
        // partially (point1 x=500 beyond touched range -> 0 shift on x
        // axis extremes... only one touched point, so all get its delta
        // where coordinate equals, else per IUP rules).
        let base = font.outline(1);
        assert_eq!(base.contours[0].points[0].x, 0.0);
        let varied = font.outline_varied(1, &[1.0]);
        assert_eq!(varied.contours[0].points[0].x, 50.0);
        let half = font.outline_varied(1, &[0.5]);
        assert_eq!(half.contours[0].points[0].x, 25.0);
        let none = font.outline_varied(1, &[0.0]);
        assert_eq!(none, base);
    }

    #[test]
    fn static_font_is_not_variable() {
        let Ok(bytes) = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf") else {
            return;
        };
        let font = Font::load(bytes).unwrap();
        assert!(!font.is_variable());
        assert!(font.variable_info().is_none());
        let a = font.glyph_id('A');
        assert_eq!(font.advance_varied(a, &[1.0]), font.advance(a));
        assert_eq!(font.outline_varied(a, &[1.0]), font.outline(a));
        assert!(font.family_name().is_some());
        assert!(font.has_glyph('A'));
        assert!(font.coverage().iter().any(|&(s, e)| s <= 0x41 && 0x41 <= e));
    }
    #[test]
    fn proof52_fvar_mutations_refused() {
        let base = synthetic_variable_font();
        let wght = base
            .windows(4)
            .position(|w| w == b"wght")
            .expect("axis tag present");
        // Default (wght+8) below min.
        let mut bad = base.clone();
        bad[wght + 8..wght + 12].copy_from_slice(&((50.0f32 * 65536.0) as i32).to_be_bytes());
        assert!(Font::load(bad).unwrap().variable_info().is_none());
        // Instance coordinate (after axis record + name/flags)
        // outside the axis range.
        let mut bad = base.clone();
        let coord = wght + 20 + 4;
        bad[coord..coord + 4].copy_from_slice(&((2000.0f32 * 65536.0) as i32).to_be_bytes());
        assert!(Font::load(bad).unwrap().variable_info().is_none());
        // fvar major version (header is 16 bytes before the axis).
        let mut bad = base;
        bad[wght - 16..wght - 14].copy_from_slice(&2u16.to_be_bytes());
        assert!(Font::load(bad).unwrap().variable_info().is_none());
    }

    #[test]
    fn hostile_variable_inputs() {
        let axis = VariationAxis {
            tag: *b"wght",
            min: 900.0,
            default: 400.0,
            max: 100.0,
            name_id: 0,
            name: None,
            avar: vec![(f32::NAN, 1.0), (1.0, f32::INFINITY)],
        };
        assert_eq!(axis.normalize(500.0), 0.0);
        assert_eq!(axis.normalize(f32::NAN), 0.0);
        let ok = VariationAxis {
            tag: *b"wght",
            min: 100.0,
            default: 400.0,
            max: 900.0,
            name_id: 0,
            name: None,
            avar: Vec::new(),
        };
        assert_eq!(ok.normalize(f32::INFINITY), 0.0);
        assert_eq!(ok.normalize(900.0), 1.0);
        assert_eq!(ok.normalize(100.0), -1.0);
        // Random soup into store/delta parsers: no panic.
        let mut state = 5u32;
        for _ in 0..100 {
            let data: Vec<u8> = (0..512)
                .map(|_| {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    (state >> 24) as u8
                })
                .collect();
            let _ = parse_item_variation_store(&data, 0);
            let _ = delta_set_index(&data, 0, 10);
            let _ = parse_packed_points(&data, 0, 100);
            let _ = parse_packed_deltas(&data, 0, 100);
        }
    }
}

#[cfg(test)]
mod proof52_tests {
    use super::*;
    fn axis(min: f32, default: f32, max: f32, avar: Vec<(f32, f32)>) -> VariationAxis {
        VariationAxis {
            tag: *b"wght",
            min,
            default,
            max,
            name_id: 0,
            name: None,
            avar,
        }
    }
    #[test]
    fn proof52_malformed_region_axis_does_not_participate() {
        // Peak 0 = axis does not participate (neutral scalar 1).
        assert_eq!(axis_scalar(0.5, 0.0, 0.0, 0.0), 1.0);
        // Malformed ordering must contribute no delta, not full.
        assert_eq!(axis_scalar(0.5, 0.8, 0.5, 1.0), 0.0);
        assert_eq!(axis_scalar(0.5, 0.0, 0.5, 0.2), 0.0);
        assert_eq!(axis_scalar(-0.5, -1.0, -0.5, 0.5), 0.0);
        assert_eq!(axis_scalar(0.5, -0.5, 0.5, 1.0), 0.0);
        // Well-formed still ramps.
        assert_eq!(axis_scalar(0.5, 0.0, 1.0, 1.0), 0.5);
        assert_eq!(axis_scalar(-0.5, -1.0, -1.0, 0.0), 0.5);
    }
    #[test]
    fn proof52_avar_and_default_sanity() {
        // Default outside [min, max] is a hostile axis: no movement.
        assert_eq!(axis(100.0, 50.0, 900.0, vec![]).normalize(900.0), 0.0);
        assert_eq!(axis(100.0, 950.0, 900.0, vec![]).normalize(100.0), 0.0);
        // avar maps must be spec-shaped: (-1,-1) (0,0) (1,1)
        // endpoints, strictly increasing from, monotonic to.
        // Anything else is ignored (identity), never applied.
        let bad_maps: Vec<Vec<(f32, f32)>> = vec![
            vec![(-1.0, -1.0), (0.5, 0.25), (1.0, 1.0)], // no (0,0)
            vec![(-1.0, -0.5), (0.0, 0.0), (1.0, 1.0)],  // endpoint moved
            vec![(-1.0, -1.0), (0.0, 0.0), (0.0, 0.5), (1.0, 1.0)], // dup from
            vec![(-1.0, -1.0), (0.0, 0.0), (0.5, -0.5), (1.0, 1.0)], // to decreases
            vec![(-1.0, -1.0), (0.0, 0.0), (1.5, 1.0)],  // out of range
        ];
        for map in bad_maps {
            assert_eq!(apply_avar(&map, 0.5), 0.5, "{map:?}");
        }
        let good = vec![(-1.0, -1.0), (0.0, 0.0), (0.5, 0.25), (1.0, 1.0)];
        assert_eq!(apply_avar(&good, 0.5), 0.25);
    }
}
