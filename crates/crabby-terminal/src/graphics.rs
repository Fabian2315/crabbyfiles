//! Inline graphics protocols: sixel (DCS) and kitty graphics
//! (APC `_G`) parsing, planning and bounded storage (Leap-7).
//!
//! `capabilities.rs` can *advertise* sixel / kitty graphics and
//! `vt.rs` can classify the DCS/APC strings, but nothing could
//! say what a given payload asks for, whether it is safe to
//! honour, or how much memory / screen space it would take.
//! That gap is dangerous in both directions: a renderer that
//! trusts the header allocates whatever a program claims
//! (a 60000x60000 sixel, a kitty chunk stream that never ends),
//! and a renderer that guesses drops legitimate images.
//!
//! This module is the pure, hostile-input-safe data layer:
//!
//! - [`parse_sixel`]: DCS parameter bytes, raster attributes
//!   (`"Pan;Pad;Ph;Pv`), colour registers (`#Pc;Pu;Px;Py;Pz`,
//!   RGB and HLS), repeat introducers (`!Pn`), band separators
//!   (`$`, `-`), and the actual sixel data bytes (`?`..=`~`).
//!   It computes the true pixel extent from the data (not just
//!   the claim), counts colours, and refuses anything past the
//!   caps below *before* any allocation proportional to it.
//! - [`parse_kitty`]: APC `_G` control data (`a=`, `f=`, `s=`,
//!   `v=`, `c=`/`r=` placement cells, `i=`/`p=` ids, `z=`,
//!   `m=` chunking, `q=` quiet, `d=` delete specs, …) plus a
//!   strictly validated base64 payload whose decoded length is
//!   computed arithmetically, never by decoding first.
//! - [`KittyAssembler`]: chunked transmission (`m=1` … `m=0`)
//!   with a total-size cap; a stream that exceeds it, changes
//!   id mid-flight, or is abandoned is dropped, not buffered.
//! - [`ImageStore`]: the bounded registry a renderer would
//!   keep — total pixel/byte budgets, per-image caps, LRU
//!   eviction that is *reported*, placement footprints in
//!   cells, and kitty-style deletion (by id, by z-band, all).
//! - [`kitty_response`] / [`sixel_supported_reply`]: the reply
//!   bytes a terminal owes a querying program, so a client can
//!   fall back instead of hanging.
//!
//! Nothing here decodes PNGs, rasterises sixels or touches the
//! renderer; it decides *whether* and *how big*, which is the
//! part that must be right before pixels exist. Honest limits:
//! sixel colour values are validated and converted, not
//! dithered; kitty `f=100` payloads are sized, not decoded
//! (a PNG header probe is included for dimension cross-checks).

/// Hard cap on one sixel payload (bytes after `DCS … q`).
pub const MAX_SIXEL_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on one kitty control+payload chunk.
pub const MAX_KITTY_CHUNK_BYTES: usize = 1024 * 1024;
/// Hard cap on a whole (assembled) kitty transmission.
pub const MAX_KITTY_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Widest / tallest image either protocol may claim, in pixels.
pub const MAX_IMAGE_DIM: u32 = 8192;
/// Most pixels one image may occupy (64 MPix).
pub const MAX_IMAGE_PIXELS: u64 = 64 * 1024 * 1024;
/// Most colour registers one sixel may define.
pub const MAX_SIXEL_COLORS: usize = 1024;
/// Most images the store retains at once.
pub const MAX_STORED_IMAGES: usize = 128;
/// Default store budget: decoded RGBA bytes retained.
pub const DEFAULT_STORE_BUDGET_BYTES: u64 = 128 * 1024 * 1024;
/// Largest placement footprint, in cells, on either axis.
pub const MAX_PLACEMENT_CELLS: u32 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphicsError {
    Empty,
    TooLarge {
        what: &'static str,
        limit: u64,
        got: u64,
    },
    Malformed(&'static str),
    Unsupported(&'static str),
    DimensionMismatch {
        claimed: (u32, u32),
        actual: (u32, u32),
    },
}

impl std::fmt::Display for GraphicsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "empty graphics payload"),
            Self::TooLarge { what, limit, got } => {
                write!(f, "{what} too large: {got} exceeds limit {limit}")
            }
            Self::Malformed(why) => write!(f, "malformed graphics payload: {why}"),
            Self::Unsupported(why) => write!(f, "unsupported graphics feature: {why}"),
            Self::DimensionMismatch { claimed, actual } => write!(
                f,
                "claimed {}x{} but payload is {}x{}",
                claimed.0, claimed.1, actual.0, actual.1
            ),
        }
    }
}
impl std::error::Error for GraphicsError {}

fn check_dim(w: u32, h: u32) -> Result<u64, GraphicsError> {
    if w == 0 || h == 0 {
        return Err(GraphicsError::Malformed("zero image dimension"));
    }
    if w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
        return Err(GraphicsError::TooLarge {
            what: "image dimension",
            limit: MAX_IMAGE_DIM as u64,
            got: w.max(h) as u64,
        });
    }
    let pixels = w as u64 * h as u64;
    if pixels > MAX_IMAGE_PIXELS {
        return Err(GraphicsError::TooLarge {
            what: "image pixels",
            limit: MAX_IMAGE_PIXELS,
            got: pixels,
        });
    }
    Ok(pixels)
}

/// Cell footprint of a `w`x`h` pixel image in `cell_w`x`cell_h`
/// cells, honouring an explicit kitty `c=`/`r=` request (one
/// axis may be derived from the other, preserving aspect).
/// Always at least 1x1 and never past [`MAX_PLACEMENT_CELLS`].
pub fn placement_cells(
    w: u32,
    h: u32,
    cell_w: u32,
    cell_h: u32,
    want_cols: Option<u32>,
    want_rows: Option<u32>,
) -> (u32, u32) {
    // u128 throughout: direct callers are not parser-capped,
    // and c * cell_w * h overflows u64 at u32 extremes
    // (proof round 4). The result is clamped below anyway.
    let cw = u128::from(cell_w.max(1));
    let ch = u128::from(cell_h.max(1));
    let natural_cols = u128::from(w).div_ceil(cw).max(1);
    let natural_rows = u128::from(h).div_ceil(ch).max(1);
    let (cols, rows) = match (want_cols, want_rows) {
        (Some(c), Some(r)) => (u128::from(c), u128::from(r)),
        (Some(c), None) => {
            // rows = cols * cell_w * h / (w * cell_h)
            let rows = if w == 0 {
                natural_rows
            } else {
                (u128::from(c) * cw * u128::from(h)).div_ceil(u128::from(w) * ch)
            };
            (u128::from(c), rows)
        }
        (None, Some(r)) => {
            let cols = if h == 0 {
                natural_cols
            } else {
                (u128::from(r) * ch * u128::from(w)).div_ceil(u128::from(h) * cw)
            };
            (cols, u128::from(r))
        }
        (None, None) => (natural_cols, natural_rows),
    };
    (
        cols.clamp(1, u128::from(MAX_PLACEMENT_CELLS)) as u32,
        rows.clamp(1, u128::from(MAX_PLACEMENT_CELLS)) as u32,
    )
}

// ---------------------------------------------------------------- sixel

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SixelColor {
    pub index: u16,
    /// RGB, 0..=255 per channel (converted from 0..=100 or HLS).
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SixelImage {
    /// Pixel extent computed from the data itself.
    pub width: u32,
    pub height: u32,
    /// Raster-attribute claim (`"1;1;Ph;Pv`), if present.
    pub claimed: Option<(u32, u32)>,
    /// Aspect numerator/denominator from raster attributes.
    pub aspect: (u32, u32),
    pub colors: Vec<SixelColor>,
    /// Highest colour register referenced by data or definition.
    pub max_color_index: Option<u16>,
    /// Number of six-row bands.
    pub bands: u32,
    /// Data bytes consumed (sixel chars, repeats expanded count).
    pub data_columns: u64,
    /// DCS parameters: P1 (aspect), P2 (background), P3 (grid).
    pub params: (u32, u32, u32),
    /// True when P2 == 1 (transparent / no background fill).
    pub transparent_background: bool,
}

impl SixelImage {
    pub fn pixels(&self) -> u64 {
        self.width as u64 * self.height as u64
    }
    /// Decoded RGBA size a renderer would allocate.
    pub fn rgba_bytes(&self) -> u64 {
        self.pixels().saturating_mul(4)
    }
    pub fn color(&self, index: u16) -> Option<SixelColor> {
        self.colors.iter().rev().find(|c| c.index == index).copied()
    }
}

fn hls_to_rgb(h: u32, l: u32, s: u32) -> (u8, u8, u8) {
    // DEC HLS: h 0..=360, l/s 0..=100.
    let h = (h % 360) as f64 / 60.0;
    let l = l.min(100) as f64 / 100.0;
    let s = s.min(100) as f64 / 100.0;
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match h as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let conv = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (conv(r), conv(g), conv(b))
}

/// Parse a sixel DCS payload. Accepts either the full string
/// payload (`P1;P2;P3q…data`) as `vt.rs` reports it, or bare
/// data beginning with raster attributes / colour / sixels.
/// The terminating ST/BEL must already be stripped.
pub fn parse_sixel(payload: &[u8]) -> Result<SixelImage, GraphicsError> {
    if payload.is_empty() {
        return Err(GraphicsError::Empty);
    }
    if payload.len() > MAX_SIXEL_BYTES {
        return Err(GraphicsError::TooLarge {
            what: "sixel payload bytes",
            limit: MAX_SIXEL_BYTES as u64,
            got: payload.len() as u64,
        });
    }
    // Split header params from data at the final 'q' introducer,
    // but only when what precedes it is digits/semicolons (a 'q'
    // is also a valid sixel data byte, value 0x12).
    let mut params = (0u32, 0u32, 0u32);
    let mut data: &[u8] = payload;
    if let Some(qpos) = payload.iter().position(|&b| b == b'q') {
        let head = &payload[..qpos];
        if head.iter().all(|&b| b.is_ascii_digit() || b == b';') {
            let mut it = head.split(|&b| b == b';');
            let mut vals = [0u32; 3];
            for slot in vals.iter_mut() {
                if let Some(part) = it.next() {
                    if !part.is_empty() {
                        *slot = parse_u32_capped(part, 1_000_000)
                            .ok_or(GraphicsError::Malformed("sixel DCS parameter"))?;
                    }
                }
            }
            if it.next().is_some() {
                return Err(GraphicsError::Malformed("too many sixel DCS parameters"));
            }
            params = (vals[0], vals[1], vals[2]);
            data = &payload[qpos + 1..];
        }
    }
    if data.is_empty() {
        return Err(GraphicsError::Empty);
    }

    let mut colors: Vec<SixelColor> = Vec::new();
    // Index -> slot, so redefining a register is O(1): a
    // linear scan per definition made a payload of repeated
    // redefinitions quadratic (proof round 11).
    let mut color_slots: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
    let mut saw_raster = false;
    let mut claimed: Option<(u32, u32)> = None;
    let mut aspect = (1u32, 1u32);
    let mut max_color_index: Option<u16> = None;
    let mut x: u64 = 0;
    let mut max_x: u64 = 0;
    let mut band: u64 = 0;
    let mut max_band: u64 = 0;
    let mut data_columns: u64 = 0;
    let mut saw_data = false;
    let mut i = 0usize;
    while i < data.len() {
        match data[i] {
            b'"' => {
                // Raster attributes: "Pan;Pad;Ph;Pv — exactly
                // once, aspect or aspect+claim, never partial
                // (a 3-field claim was silently ignored, a
                // second block silently overwrote the first,
                // and zero aspect was clamped to 1).
                if saw_raster {
                    return Err(GraphicsError::Malformed(
                        "duplicate sixel raster attributes",
                    ));
                }
                saw_raster = true;
                let (nums, next) = parse_semi_numbers(data, i + 1, 4)?;
                if nums.len() != 2 && nums.len() != 4 {
                    return Err(GraphicsError::Malformed(
                        "raster attributes need aspect or aspect+size",
                    ));
                }
                if nums[0] == 0 || nums[1] == 0 {
                    return Err(GraphicsError::Malformed("zero sixel aspect"));
                }
                aspect = (nums[0], nums[1]);
                if nums.len() == 4 {
                    // A claim past the caps is refused even if the
                    // data is small: renderers pre-allocate from it.
                    check_dim(nums[2], nums[3])?;
                    claimed = Some((nums[2], nums[3]));
                }
                i = next;
            }
            b'#' => {
                let (nums, next) = parse_semi_numbers(data, i + 1, 5)?;
                if nums.is_empty() {
                    return Err(GraphicsError::Malformed("colour introducer without index"));
                }
                let index = u16::try_from(nums[0])
                    .map_err(|_| GraphicsError::Malformed("colour index too large"))?;
                max_color_index = Some(max_color_index.map_or(index, |m| m.max(index)));
                if nums.len() >= 5 {
                    if colors.len() >= MAX_SIXEL_COLORS && !color_slots.contains_key(&index) {
                        return Err(GraphicsError::TooLarge {
                            what: "sixel colour registers",
                            limit: MAX_SIXEL_COLORS as u64,
                            got: colors.len() as u64 + 1,
                        });
                    }
                    let (r, g, b) = match nums[1] {
                        2 => {
                            let conv = |v: u32| {
                                if v > 100 {
                                    return Err(GraphicsError::Malformed(
                                        "sixel RGB component over 100",
                                    ));
                                }
                                Ok((v * 255 / 100) as u8)
                            };
                            (conv(nums[2])?, conv(nums[3])?, conv(nums[4])?)
                        }
                        1 => {
                            if nums[2] > 360 || nums[3] > 100 || nums[4] > 100 {
                                return Err(GraphicsError::Malformed("sixel HLS out of range"));
                            }
                            hls_to_rgb(nums[2], nums[3], nums[4])
                        }
                        _ => return Err(GraphicsError::Malformed("sixel colour space not 1/2")),
                    };
                    // Redefinition replaces, never grows unboundedly.
                    if let Some(&slot) = color_slots.get(&index) {
                        colors[slot] = SixelColor { index, r, g, b };
                    } else {
                        color_slots.insert(index, colors.len());
                        colors.push(SixelColor { index, r, g, b });
                    }
                } else if nums.len() != 1 {
                    return Err(GraphicsError::Malformed("partial colour definition"));
                }
                i = next;
            }
            b'!' => {
                let (nums, next) = parse_semi_numbers(data, i + 1, 1)?;
                let repeat = nums.first().copied().unwrap_or(0) as u64;
                if repeat == 0 {
                    return Err(GraphicsError::Malformed("repeat count zero"));
                }
                // The next byte must be a sixel data byte.
                let Some(&ch) = data.get(next) else {
                    return Err(GraphicsError::Malformed("repeat at end of payload"));
                };
                if !(b'?'..=b'~').contains(&ch) {
                    return Err(GraphicsError::Malformed("repeat of non-sixel byte"));
                }
                x = x.saturating_add(repeat);
                data_columns = data_columns.saturating_add(repeat);
                // Overdraw amplification: `!8192~$` repeated
                // passes width checks (x resets) while
                // data_columns grows ~1000x past the canvas
                // (proof 17).
                if data_columns > MAX_IMAGE_PIXELS {
                    return Err(GraphicsError::TooLarge {
                        what: "sixel data columns",
                        limit: MAX_IMAGE_PIXELS,
                        got: data_columns,
                    });
                }
                if x > MAX_IMAGE_DIM as u64 {
                    return Err(GraphicsError::TooLarge {
                        what: "sixel width",
                        limit: MAX_IMAGE_DIM as u64,
                        got: x,
                    });
                }
                max_x = max_x.max(x);
                saw_data = true;
                i = next + 1;
            }
            b'$' => {
                x = 0;
                i += 1;
            }
            b'-' => {
                x = 0;
                band = band.saturating_add(1);
                if band.saturating_mul(6) > MAX_IMAGE_DIM as u64 {
                    return Err(GraphicsError::TooLarge {
                        what: "sixel height",
                        limit: MAX_IMAGE_DIM as u64,
                        got: band.saturating_mul(6),
                    });
                }
                max_band = max_band.max(band);
                i += 1;
            }
            b'?'..=b'~' => {
                x = x.saturating_add(1);
                data_columns = data_columns.saturating_add(1);
                if data_columns > MAX_IMAGE_PIXELS {
                    return Err(GraphicsError::TooLarge {
                        what: "sixel data columns",
                        limit: MAX_IMAGE_PIXELS,
                        got: data_columns,
                    });
                }
                if x > MAX_IMAGE_DIM as u64 {
                    return Err(GraphicsError::TooLarge {
                        what: "sixel width",
                        limit: MAX_IMAGE_DIM as u64,
                        got: x,
                    });
                }
                max_x = max_x.max(x);
                saw_data = true;
                i += 1;
            }
            // Whitespace / CR / LF inside the string are ignored
            // by real terminals; anything else is malformed.
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            _ => return Err(GraphicsError::Malformed("unexpected byte in sixel data")),
        }
    }
    if !saw_data {
        return Err(GraphicsError::Malformed("sixel with no data columns"));
    }
    let width = max_x as u32;
    let height = ((max_band + 1) * 6) as u32;
    check_dim(width, height)?;
    if let Some((claimed_w, claimed_h)) = claimed {
        // The claim is the canvas a renderer allocates; a
        // claim smaller than the data extent truncates (or
        // overflows) that allocation. A larger canvas with
        // blank margins stays legitimate.
        // Height compares by band: a claim of 8px legitimately
        // arrives as two 6px bands (actual height 12).
        if claimed_w < width || claimed_h.div_ceil(6) < height / 6 {
            return Err(GraphicsError::DimensionMismatch {
                claimed: (claimed_w, claimed_h),
                actual: (width, height),
            });
        }
    }
    colors.sort_by_key(|c| c.index);
    Ok(SixelImage {
        width,
        height,
        claimed,
        aspect,
        colors,
        max_color_index,
        bands: (max_band + 1) as u32,
        data_columns,
        params,
        transparent_background: params.1 == 1,
    })
}

/// Parse `n;n;n` starting at `start`, at most `max` numbers.
/// Returns the numbers and the index of the first byte after
/// the last digit (the caller re-dispatches on it).
fn parse_semi_numbers(
    data: &[u8],
    start: usize,
    max: usize,
) -> Result<(Vec<u32>, usize), GraphicsError> {
    let mut nums = Vec::new();
    let mut i = start;
    loop {
        let begin = i;
        while i < data.len() && data[i].is_ascii_digit() {
            i += 1;
        }
        if i == begin {
            break;
        }
        nums.push(
            parse_u32_capped(&data[begin..i], 1_000_000)
                .ok_or(GraphicsError::Malformed("number too large"))?,
        );
        if nums.len() > max {
            return Err(GraphicsError::Malformed("too many numeric fields"));
        }
        if i < data.len() && data[i] == b';' {
            // A trailing ';' with no digits after it is an error
            // only if another field was expected; treat `1;` as
            // one field and let the caller see the ';' consumed
            // only when digits follow.
            if i + 1 < data.len() && data[i + 1].is_ascii_digit() {
                i += 1;
                continue;
            }
            break;
        }
        break;
    }
    Ok((nums, i))
}

fn parse_u32_capped(bytes: &[u8], cap: u32) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut v: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
        if v > cap as u64 {
            return None;
        }
    }
    Some(v as u32)
}

/// DA1-style answer advertising sixel: `CSI ? 62 ; 4 ; 22 c`
/// (VT220-class, sixel, ANSI colour). A program that asked
/// gets a truthful, bounded reply instead of silence.
pub fn sixel_supported_reply() -> &'static [u8] {
    b"\x1b[?62;4;22c"
}

// ---------------------------------------------------------------- kitty

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KittyAction {
    Transmit,        // a=t
    TransmitDisplay, // a=T
    Query,           // a=q
    Put,             // a=p (place existing)
    Delete,          // a=d
    Frame,           // a=f
    Animate,         // a=a
    Compose,         // a=c
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KittyFormat {
    Rgb,  // f=24
    Rgba, // f=32 (default)
    Png,  // f=100
}

impl KittyFormat {
    pub fn bytes_per_pixel(self) -> Option<u64> {
        match self {
            Self::Rgb => Some(3),
            Self::Rgba => Some(4),
            Self::Png => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KittyDelete {
    All,         // d=a
    AllFree,     // d=A
    ById,        // d=i / I
    ByNumber,    // d=n / N
    AtCursor,    // d=c / C
    ByPlacement, // d=p / P
    ByColumn,    // d=x / X
    ByRow,       // d=y / Y
    ByZ,         // d=z / Z
    ByCell,      // d=q / Q (x,y)
    ByRect,      // d=r / R
    ByAnimation, // d=f / F
    Other(char),
}

#[derive(Clone, PartialEq, Eq)]
pub struct KittyCommand {
    pub action: KittyAction,
    pub format: KittyFormat,
    /// Image width/height in pixels (`s=`/`v=`).
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub image_id: Option<u32>,
    pub image_number: Option<u32>,
    pub placement_id: Option<u32>,
    pub cols: Option<u32>,
    pub rows: Option<u32>,
    pub x_offset: u32,
    pub y_offset: u32,
    pub z: i32,
    /// More chunks follow (`m=1`).
    pub more_chunks: bool,
    /// Quiet level (`q=`): 0 reply always, 1 suppress OK, 2 suppress all.
    pub quiet: u8,
    /// Compression (`o=z` zlib) — recognised, not inflated here.
    pub compressed: bool,
    pub delete: Option<KittyDelete>,
    /// Delete spec also frees image data (uppercase d= value).
    pub delete_frees: bool,
    /// Cursor movement after display suppressed (`C=1`).
    pub no_cursor_move: bool,
    /// A chunked-transmission continuation (`m=` with no
    /// `a=`): geometry lives on the first chunk, so this
    /// chunk alone is not validated as a whole transmission.
    pub continuation: bool,
    /// Decoded payload length, computed without decoding.
    pub payload_decoded_len: usize,
    /// The base64 payload text (validated, bounded).
    pub payload_b64: String,
    /// Declared total data size (`S=`), carried so chunked
    /// transmissions can be verified at assembly (proof23).
    pub declared_data_size: Option<u32>,
    /// Unknown control keys, preserved for diagnostics (capped).
    pub unknown_keys: Vec<char>,
}

// Debug carries geometry/counts only: payload text never
// reaches logs (proof16 supplement).
impl std::fmt::Debug for KittyCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KittyCommand")
            .field("action", &self.action)
            .field("format", &self.format)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("image_id", &self.image_id)
            .field("placement_id", &self.placement_id)
            .field("quiet", &self.quiet)
            .field("payload_decoded_len", &self.payload_decoded_len)
            .field("payload_b64_len", &self.payload_b64.len())
            .field("unknown_keys", &self.unknown_keys.len())
            .finish()
    }
}

impl KittyCommand {
    /// Expected decoded size for raw formats, if dimensions are
    /// known. `None` for PNG (size is whatever the file is).
    pub fn expected_raw_bytes(&self) -> Option<u64> {
        let bpp = self.format.bytes_per_pixel()?;
        // Forged dimensions past the parser caps have no
        // expected size; unchecked multiplication overflowed
        // (panic in debug, wrap in release) at u32 extremes.
        let (w, h) = (self.width?, self.height?);
        if check_dim(w, h).is_err() {
            return None;
        }
        Some(w as u64 * h as u64 * bpp)
    }
    pub fn is_transmission(&self) -> bool {
        matches!(
            self.action,
            KittyAction::Transmit | KittyAction::TransmitDisplay | KittyAction::Frame
        )
    }
}

/// Decoded length implied by the encoded length and
/// trailing padding alone, without scanning the payload:
/// the cap check must not need the alphabet scan first
/// (proof 16).
fn base64_implied_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take(2).filter(|b| **b == b'=').count();
    Some(bytes.len() / 4 * 3 - padding)
}

/// Strict base64 validation + decoded-length computation.
/// Whitespace is *not* accepted inside a kitty payload (the
/// spec forbids it and leniency hides truncation bugs).
/// A payload whose implied decoded length passes
/// [`MAX_KITTY_TOTAL_BYTES`] is refused before the
/// alphabet scan, not after scanning it whole.
pub fn base64_decoded_len(text: &str) -> Result<usize, GraphicsError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(GraphicsError::Malformed(
            "base64 length not a multiple of 4",
        ));
    }
    if let Some(implied) = base64_implied_len(bytes) {
        if implied > MAX_KITTY_TOTAL_BYTES {
            return Err(GraphicsError::TooLarge {
                what: "decoded base64",
                limit: MAX_KITTY_TOTAL_BYTES as u64,
                got: implied as u64,
            });
        }
    }
    let mut padding = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {
                if padding > 0 {
                    return Err(GraphicsError::Malformed("base64 data after padding"));
                }
            }
            b'=' => {
                padding += 1;
                if padding > 2 || idx < bytes.len() - 2 {
                    return Err(GraphicsError::Malformed("base64 padding misplaced"));
                }
            }
            _ => return Err(GraphicsError::Malformed("base64 alphabet violation")),
        }
    }
    // Canonical form: unused trailing bits in the final
    // quantum must be zero, else the same bytes have a
    // second spelling (`AB==` for 0x00) that lenient
    // decoders accept and strict ones refuse (proof 14).
    let val = |b: u8| -> u32 {
        match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    };
    if padding == 2 && val(bytes[bytes.len() - 3]) & 0x0F != 0 {
        return Err(GraphicsError::Malformed("base64 trailing bits set"));
    }
    if padding == 1 && val(bytes[bytes.len() - 2]) & 0x03 != 0 {
        return Err(GraphicsError::Malformed("base64 trailing bits set"));
    }
    Ok(bytes.len() / 4 * 3 - padding)
}

/// Decode bounded base64 (used for PNG header probing and by
/// tests). Refuses to allocate past `cap` decoded bytes.
pub fn base64_decode_capped(text: &str, cap: usize) -> Result<Vec<u8>, GraphicsError> {
    // Cap from the implied length first: an over-cap
    // payload is refused without scanning its alphabet.
    if let Some(implied) = base64_implied_len(text.as_bytes()) {
        if implied > cap {
            return Err(GraphicsError::TooLarge {
                what: "decoded base64",
                limit: cap as u64,
                got: implied as u64,
            });
        }
    }
    let len = base64_decoded_len(text)?;
    if len > cap {
        return Err(GraphicsError::TooLarge {
            what: "decoded base64",
            limit: cap as u64,
            got: len as u64,
        });
    }
    let val = |b: u8| -> u32 {
        match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(len);
    for quad in bytes.chunks_exact(4) {
        let n = (val(quad[0]) << 18) | (val(quad[1]) << 12) | (val(quad[2]) << 6) | val(quad[3]);
        out.push((n >> 16) as u8);
        if quad[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if quad[3] != b'=' {
            out.push(n as u8);
        }
    }
    debug_assert_eq!(out.len(), len);
    Ok(out)
}

/// Probe a PNG header (signature + IHDR) for dimensions, so a
/// kitty `f=100` claim can be cross-checked before decoding.
/// Returns `None` for non-PNG / truncated input.
pub fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    // Signature + complete IHDR chunk (length, type, 13
    // data bytes, CRC): a 24-byte prefix is a truncated
    // header, not a probe result (proof 14).
    if bytes.len() < 33 || &bytes[..8] != SIG {
        return None;
    }
    // First chunk must be a 13-byte IHDR.
    if &bytes[8..12] != [0, 0, 0, 13] || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    // Dimensions past the image caps are not usable here.
    if check_dim(w, h).is_err() {
        return None;
    }
    // IHDR field domains + chunk CRC (proof25): a
    // spec-invalid header is not a PNG header, and its
    // dimensions must not cross-check an f=100 claim.
    let (bit_depth, colour_type, compression, filter, interlace) =
        (bytes[24], bytes[25], bytes[26], bytes[27], bytes[28]);
    let depth_ok = match colour_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    };
    if !depth_ok || compression != 0 || filter != 0 || interlace > 1 {
        return None;
    }
    let stored_crc = u32::from_be_bytes(bytes[29..33].try_into().ok()?);
    if crate::grid_codec::crc32(&bytes[12..29]) != stored_crc {
        return None;
    }
    Some((w, h))
}

/// proof21: a final f=100 transmission must actually carry
/// a PNG header; non-PNG payloads parsed as ready. Only the
/// header prefix is decoded.
fn validate_png_payload(cmd: &KittyCommand) -> Result<(), GraphicsError> {
    if !cmd.is_transmission()
        || cmd.continuation
        || cmd.more_chunks
        || cmd.compressed
        || cmd.format != KittyFormat::Png
    {
        return Ok(());
    }
    let prefix: String = cmd.payload_b64.chars().take(44).collect();
    let decoded = base64_decode_capped(&prefix, 64).unwrap_or_default();
    match png_dimensions(&decoded) {
        Some((w, h)) => {
            if cmd.width.is_some_and(|cw| cw != w) || cmd.height.is_some_and(|ch| ch != h) {
                return Err(GraphicsError::Malformed(
                    "kitty PNG dimensions do not match s=/v=",
                ));
            }
            Ok(())
        }
        None => Err(GraphicsError::Malformed("kitty f=100 payload is not a PNG")),
    }
}

/// Parse one kitty APC payload: the part after `ESC _`, i.e.
/// `G<control>;<base64>` (payload optional for delete/put).
pub fn parse_kitty(payload: &[u8]) -> Result<KittyCommand, GraphicsError> {
    if payload.is_empty() {
        return Err(GraphicsError::Empty);
    }
    if payload.len() > MAX_KITTY_CHUNK_BYTES {
        return Err(GraphicsError::TooLarge {
            what: "kitty chunk bytes",
            limit: MAX_KITTY_CHUNK_BYTES as u64,
            got: payload.len() as u64,
        });
    }
    if payload[0] != b'G' {
        return Err(GraphicsError::Malformed(
            "APC payload is not kitty graphics (_G)",
        ));
    }
    let text = std::str::from_utf8(&payload[1..])
        .map_err(|_| GraphicsError::Malformed("kitty payload is not UTF-8"))?;
    let (control, b64) = match text.split_once(';') {
        Some((c, p)) => (c, p),
        None => (text, ""),
    };
    let mut cmd = KittyCommand {
        action: KittyAction::TransmitDisplay,
        format: KittyFormat::Rgba,
        width: None,
        height: None,
        image_id: None,
        image_number: None,
        placement_id: None,
        cols: None,
        rows: None,
        x_offset: 0,
        y_offset: 0,
        z: 0,
        more_chunks: false,
        quiet: 0,
        compressed: false,
        delete: None,
        delete_frees: false,
        no_cursor_move: false,
        continuation: false,
        payload_decoded_len: 0,
        payload_b64: String::new(),
        declared_data_size: None,
        unknown_keys: Vec::new(),
    };
    // Hash set, not a Vec scan: a 1 MiB chunk can carry
    // ~200k distinct unknown keys, and a linear duplicate
    // check per pair is quadratic CPU on hostile input.
    let mut seen_keys: std::collections::HashSet<char> = std::collections::HashSet::new();
    let mut declared_data_size: Option<u32> = None;
    if !control.is_empty() {
        for pair in control.split(',') {
            let mut chars = pair.chars();
            let key = chars
                .next()
                .ok_or(GraphicsError::Malformed("empty kitty control pair"))?;
            if chars.next() != Some('=') {
                return Err(GraphicsError::Malformed("kitty control pair without '='"));
            }
            let value: &str = &pair[key.len_utf8() + 1..];
            if !seen_keys.insert(key) {
                return Err(GraphicsError::Malformed("duplicate kitty control key"));
            }
            let num = |cap: u32| -> Result<u32, GraphicsError> {
                if value.is_empty() || value.len() > 10 {
                    return Err(GraphicsError::Malformed("kitty numeric value"));
                }
                parse_u32_capped(value.as_bytes(), cap)
                    .ok_or(GraphicsError::Malformed("kitty numeric value out of range"))
            };
            match key {
                'a' => {
                    cmd.action = match value {
                        "t" => KittyAction::Transmit,
                        "T" => KittyAction::TransmitDisplay,
                        "q" => KittyAction::Query,
                        "p" => KittyAction::Put,
                        "d" => KittyAction::Delete,
                        "f" => KittyAction::Frame,
                        "a" => KittyAction::Animate,
                        "c" => KittyAction::Compose,
                        _ => return Err(GraphicsError::Unsupported("kitty action")),
                    }
                }
                'f' => {
                    cmd.format = match num(1000)? {
                        24 => KittyFormat::Rgb,
                        32 => KittyFormat::Rgba,
                        100 => KittyFormat::Png,
                        _ => return Err(GraphicsError::Unsupported("kitty pixel format")),
                    }
                }
                's' => cmd.width = Some(num(MAX_IMAGE_DIM)?),
                'v' => cmd.height = Some(num(MAX_IMAGE_DIM)?),
                'i' => cmd.image_id = Some(num(u32::MAX / 2)?),
                'I' => cmd.image_number = Some(num(u32::MAX / 2)?),
                'p' => cmd.placement_id = Some(num(u32::MAX / 2)?),
                'c' => cmd.cols = Some(num(MAX_PLACEMENT_CELLS)?),
                'r' => cmd.rows = Some(num(MAX_PLACEMENT_CELLS)?),
                'X' => cmd.x_offset = num(100_000)?,
                'Y' => cmd.y_offset = num(100_000)?,
                'x' => cmd.x_offset = num(100_000)?, // delete-by-cell x
                'y' => cmd.y_offset = num(100_000)?,
                'z' => {
                    // Canonical decimal: no `+5`, `05`, `-0`.
                    let digits = value.strip_prefix('-').unwrap_or(value);
                    if digits.is_empty()
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                        || (digits.len() > 1 && digits.starts_with('0'))
                        || value == "-0"
                    {
                        return Err(GraphicsError::Malformed("kitty z value"));
                    }
                    cmd.z = value
                        .parse::<i32>()
                        .map_err(|_| GraphicsError::Malformed("kitty z value"))?;
                    if cmd.z.unsigned_abs() > 1_000_000 {
                        return Err(GraphicsError::Malformed("kitty z out of range"));
                    }
                }
                'm' => cmd.more_chunks = num(1)? == 1,
                'q' => cmd.quiet = num(2)? as u8,
                'C' => cmd.no_cursor_move = num(1)? == 1,
                'o' => {
                    if value == "z" {
                        cmd.compressed = true;
                    } else {
                        return Err(GraphicsError::Unsupported("kitty compression"));
                    }
                }
                'd' => {
                    let mut vc = value.chars();
                    let spec = vc
                        .next()
                        .ok_or(GraphicsError::Malformed("empty kitty delete spec"))?;
                    if vc.next().is_some() {
                        return Err(GraphicsError::Malformed("kitty delete spec too long"));
                    }
                    cmd.delete_frees = spec.is_ascii_uppercase();
                    cmd.delete = Some(match spec.to_ascii_lowercase() {
                        'a' => KittyDelete::All,
                        'i' => KittyDelete::ById,
                        'n' => KittyDelete::ByNumber,
                        'c' => KittyDelete::AtCursor,
                        'p' => KittyDelete::ByPlacement,
                        'x' => KittyDelete::ByColumn,
                        'y' => KittyDelete::ByRow,
                        'z' => KittyDelete::ByZ,
                        'q' => KittyDelete::ByCell,
                        'r' => KittyDelete::ByRect,
                        'f' => KittyDelete::ByAnimation,
                        // Unknown specs are refused, not
                        // carried as ready commands the store
                        // silently no-ops (proof 17).
                        _ => return Err(GraphicsError::Malformed("unknown kitty delete spec")),
                    });
                    if spec.eq_ignore_ascii_case(&'a') && cmd.delete_frees {
                        cmd.delete = Some(KittyDelete::AllFree);
                    }
                }
                // Recognised-but-not-modelled numeric keys:
                // S (data size), O (offset), N (frame number),
                // w/h (source rect), U (unicode placeholder).
                'S' => declared_data_size = Some(num(u32::MAX / 2)?),
                'O' | 'N' | 'w' | 'h' | 'U' | 'P' | 'Q' | 'H' | 'V' => {
                    let _ = num(u32::MAX / 2)?;
                }
                // t= transmission medium: only direct (d)
                // is modelled. f/t/s name a file, temp file
                // or shared-memory object as the payload;
                // dropping the key parsed them as direct
                // transmissions (proof25).
                't' => {
                    if value != "d" {
                        return Err(GraphicsError::Unsupported("kitty transmission medium"));
                    }
                }
                other => {
                    if cmd.unknown_keys.len() < 16 {
                        cmd.unknown_keys.push(other);
                    }
                }
            }
        }
    }
    cmd.continuation = seen_keys.contains(&'m') && !seen_keys.contains(&'a');
    // Dimensions, when both present, must fit the caps; a raw
    // transmission must carry both (PNG may omit them).
    if let (Some(w), Some(h)) = (cmd.width, cmd.height) {
        check_dim(w, h)?;
    }
    if cmd.is_transmission() && !cmd.continuation && cmd.format != KittyFormat::Png {
        match (cmd.width, cmd.height) {
            (Some(_), Some(_)) => {}
            _ => {
                return Err(GraphicsError::Malformed(
                    "raw kitty transmission without s=/v= dimensions",
                ))
            }
        }
    }
    if cmd.cols == Some(0) || cmd.rows == Some(0) {
        return Err(GraphicsError::Malformed("zero placement cells"));
    }
    cmd.payload_decoded_len = base64_decoded_len(b64)?;
    if cmd.payload_decoded_len > MAX_KITTY_TOTAL_BYTES {
        return Err(GraphicsError::TooLarge {
            what: "kitty payload",
            limit: MAX_KITTY_TOTAL_BYTES as u64,
            got: cmd.payload_decoded_len as u64,
        });
    }
    // A final (non-chunked) raw transmission must match its
    // declared geometry exactly — short reads render garbage,
    // long reads are a smuggling channel.
    if cmd.is_transmission() && !cmd.continuation && !cmd.more_chunks && !cmd.compressed {
        if let Some(expected) = cmd.expected_raw_bytes() {
            if cmd.payload_decoded_len as u64 != expected {
                return Err(GraphicsError::Malformed(
                    "kitty raw payload length does not match s*v*bytes-per-pixel",
                ));
            }
        }
    }
    if cmd.action == KittyAction::Delete && cmd.delete.is_none() {
        cmd.delete = Some(KittyDelete::AtCursor);
    }
    // A delete spec on a non-delete action, missing delete
    // operands, a payload on a non-transmission action,
    // zero ids, and a lying S= all parsed as ready
    // commands (proof 17).
    validate_kitty_operands(&cmd, &seen_keys)?;
    cmd.declared_data_size = declared_data_size;
    if let Some(declared) = declared_data_size {
        if !cmd.more_chunks && !cmd.continuation && declared as usize != cmd.payload_decoded_len {
            return Err(GraphicsError::Malformed(
                "kitty S= data size does not match payload",
            ));
        }
    }
    cmd.payload_b64 = b64.to_string();
    validate_png_payload(&cmd)?;
    Ok(cmd)
}

/// Action/operand consistency shared by the parser and
/// forged-chunk revalidation. `seen_keys` is empty for
/// forged chunks, where presence of x/y/z operands cannot
/// be distinguished from their zero defaults; id/number/
/// placement operands are Options and check exactly.
fn validate_kitty_operands(
    cmd: &KittyCommand,
    seen_keys: &std::collections::HashSet<char>,
) -> Result<(), GraphicsError> {
    if cmd.continuation {
        // proof21: continuation chunks carry only m= and
        // payload; a delete spec (or other semantic operand
        // keys) on one was silently swallowed.
        if cmd.delete.is_some()
            || cmd.declared_data_size.is_some()
            // Forged chunks carry no seen_keys: id/number/
            // placement operands are Options and check
            // exactly; offsets/z are not (zero defaults).
            || cmd.image_id.is_some()
            || cmd.image_number.is_some()
            || cmd.placement_id.is_some()
            || !cmd.unknown_keys.is_empty()
            || seen_keys.iter().any(|k| {
                // Only m= (and t=d, the direct medium) may
                // ride a continuation; every other semantic
                // or unknown key is refused, not swallowed
                // (proof25).
                !matches!(k, 'm' | 't')
            })
        {
            return Err(GraphicsError::Malformed(
                "kitty continuation chunk carries semantic operands",
            ));
        }
        return Ok(());
    }
    if cmd.delete.is_some() && cmd.action != KittyAction::Delete {
        return Err(GraphicsError::Malformed(
            "kitty delete spec on a non-delete action",
        ));
    }
    for id in [cmd.image_id, cmd.image_number, cmd.placement_id] {
        if id == Some(0) {
            return Err(GraphicsError::Malformed("kitty id 0 is reserved"));
        }
    }
    // Payload only where the spec carries one.
    let payload_allowed = matches!(
        cmd.action,
        KittyAction::Transmit
            | KittyAction::TransmitDisplay
            | KittyAction::Query
            | KittyAction::Frame
    );
    if !payload_allowed && cmd.payload_decoded_len > 0 {
        return Err(GraphicsError::Malformed(
            "kitty payload on a non-transmission action",
        ));
    }
    // Actions that name an existing image must name one.
    if matches!(
        cmd.action,
        KittyAction::Put | KittyAction::Frame | KittyAction::Animate | KittyAction::Compose
    ) && cmd.image_id.is_none()
        && cmd.image_number.is_none()
    {
        return Err(GraphicsError::Malformed("kitty action without an image id"));
    }
    if cmd.action == KittyAction::Delete {
        let parsed = !seen_keys.is_empty();
        let need = |present: bool, what: &'static str| -> Result<(), GraphicsError> {
            if present {
                Ok(())
            } else {
                Err(GraphicsError::Malformed(what))
            }
        };
        match cmd.delete {
            Some(KittyDelete::ById) => {
                need(cmd.image_id.is_some(), "kitty delete by id without i=")?
            }
            Some(KittyDelete::ByNumber) => need(
                cmd.image_number.is_some(),
                "kitty delete by number without I=",
            )?,
            Some(KittyDelete::ByPlacement) => need(
                cmd.image_id.is_some() && cmd.placement_id.is_some(),
                "kitty delete by placement without i=/p=",
            )?,
            Some(KittyDelete::ByColumn) => need(
                !parsed || seen_keys.contains(&'x'),
                "kitty delete by column without x=",
            )?,
            Some(KittyDelete::ByRow) => need(
                !parsed || seen_keys.contains(&'y'),
                "kitty delete by row without y=",
            )?,
            Some(KittyDelete::ByCell) | Some(KittyDelete::ByRect) => need(
                !parsed || (seen_keys.contains(&'x') && seen_keys.contains(&'y')),
                "kitty delete by cell/rect without x=/y=",
            )?,
            Some(KittyDelete::ByZ) => need(
                !parsed || seen_keys.contains(&'z'),
                "kitty delete by z without z=",
            )?,
            Some(KittyDelete::ByAnimation) => need(
                cmd.image_id.is_some(),
                "kitty delete by animation without i=",
            )?,
            Some(KittyDelete::Other(_)) => {
                return Err(GraphicsError::Malformed("unknown kitty delete spec"))
            }
            _ => {}
        }
    }
    Ok(())
}

/// Reply owed to a kitty client: `APC G i=<id>;OK ST` or an
/// error code (`EINVAL:…`, `ENOSPC:…`, `ENOENT:…`). Honours
/// the `q=` quiet level: `None` means send nothing.
pub fn kitty_response(cmd: &KittyCommand, result: Result<(), &GraphicsError>) -> Option<Vec<u8>> {
    // Forged quiet past the parser's domain refuses
    // (proof 16 supplement: it fell through to
    // "reply always", fail-open).
    if cmd.quiet > 2 {
        return None;
    }
    match (cmd.quiet, &result) {
        (2, _) => return None,
        (1, Ok(())) => return None,
        _ => {}
    }
    let id = cmd.image_id.unwrap_or(0);
    let body = match result {
        Ok(()) => "OK".to_string(),
        Err(GraphicsError::TooLarge { .. }) => "ENOSPC:payload too large".to_string(),
        Err(GraphicsError::Unsupported(why)) => format!("EINVAL:unsupported {why}"),
        Err(e) => format!("EINVAL:{e}"),
    };
    // Error text is ours, but keep the reply single-line safe.
    let body: String = body
        .chars()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(120)
        .collect();
    Some(format!("\x1b_Gi={id};{body}\x1b\\").into_bytes())
}

/// Revalidate one kitty chunk whose pub fields may have been
/// forged after `parse_kitty`: payload length is recomputed
/// from the base64 text and must match the recorded field,
/// geometry/placement/quiet values must be in the domains
/// the parser enforces, and a final raw transmission must
/// match its declared geometry.
fn validate_kitty_chunk(cmd: &KittyCommand) -> Result<(), GraphicsError> {
    if cmd.payload_b64.len() > MAX_KITTY_CHUNK_BYTES {
        return Err(GraphicsError::TooLarge {
            what: "kitty chunk bytes",
            limit: MAX_KITTY_CHUNK_BYTES as u64,
            got: cmd.payload_b64.len() as u64,
        });
    }
    let decoded = base64_decoded_len(&cmd.payload_b64)?;
    if decoded != cmd.payload_decoded_len {
        return Err(GraphicsError::Malformed(
            "kitty payload_decoded_len does not match payload",
        ));
    }
    if decoded > MAX_KITTY_TOTAL_BYTES {
        return Err(GraphicsError::TooLarge {
            what: "kitty payload",
            limit: MAX_KITTY_TOTAL_BYTES as u64,
            got: decoded as u64,
        });
    }
    if cmd.quiet > 2
        || cmd.x_offset > 100_000
        || cmd.y_offset > 100_000
        || cmd.z.unsigned_abs() > 1_000_000
        || cmd.unknown_keys.len() > 16
    {
        return Err(GraphicsError::Malformed("kitty control value out of range"));
    }
    for dim in [cmd.width, cmd.height] {
        if dim.is_some_and(|d| d == 0 || d > MAX_IMAGE_DIM) {
            return Err(GraphicsError::Malformed("kitty dimension out of range"));
        }
    }
    if let (Some(w), Some(h)) = (cmd.width, cmd.height) {
        check_dim(w, h)?;
    }
    for cells in [cmd.cols, cmd.rows] {
        if cells.is_some_and(|c| c == 0 || c > MAX_PLACEMENT_CELLS) {
            return Err(GraphicsError::Malformed(
                "kitty placement cells out of range",
            ));
        }
    }
    if cmd.is_transmission() && !cmd.continuation && cmd.format != KittyFormat::Png {
        if cmd.width.is_none() || cmd.height.is_none() {
            return Err(GraphicsError::Malformed(
                "raw kitty transmission without s=/v= dimensions",
            ));
        }
    }
    if cmd.is_transmission() && !cmd.continuation && !cmd.more_chunks && !cmd.compressed {
        if let Some(expected) = cmd.expected_raw_bytes() {
            if decoded as u64 != expected {
                return Err(GraphicsError::Malformed(
                    "kitty raw payload length does not match geometry",
                ));
            }
        }
    }
    // A forged declared S= on a single-shot command was
    // checked by the parser and on assembled chunks
    // (proof23) but not here, so the assembler reported it
    // ready (proof24). Chunked heads declare the total,
    // verified on assembly; continuations refuse S= in
    // validate_kitty_operands.
    if let Some(declared) = cmd.declared_data_size {
        if !cmd.more_chunks && !cmd.continuation && declared as usize != decoded {
            return Err(GraphicsError::Malformed(
                "kitty S= data size does not match payload",
            ));
        }
    }
    validate_kitty_operands(cmd, &std::collections::HashSet::new())?;
    validate_png_payload(cmd)?;
    Ok(())
}

/// Assembles chunked kitty transmissions. Feed each parsed
/// chunk; returns the completed command (payload concatenated)
/// on the final chunk. Bounded: total decoded bytes, chunk
/// count, and identity must stay constant across chunks.
#[derive(Debug, Default)]
pub struct KittyAssembler {
    pending: Option<KittyCommand>,
    chunks: usize,
    decoded_total: usize,
}

pub const MAX_KITTY_CHUNKS: usize = 4096;

impl KittyAssembler {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn in_progress(&self) -> bool {
        self.pending.is_some()
    }
    pub fn abandon(&mut self) {
        self.pending = None;
        self.chunks = 0;
        self.decoded_total = 0;
    }
    pub fn feed(&mut self, chunk: KittyCommand) -> Result<Option<KittyCommand>, GraphicsError> {
        // Pub fields can be forged after parsing: revalidate
        // the chunk whole (payload length recomputed, never
        // trusted from payload_decoded_len) before any path
        // — single-shot included — reports it ready.
        if let Err(e) = validate_kitty_chunk(&chunk) {
            self.abandon();
            return Err(e);
        }
        if self.pending.is_none() {
            if chunk.continuation {
                // Orphan continuation: geometry lived on a
                // head we never saw; refuse, don't invent it.
                return Err(GraphicsError::Malformed(
                    "kitty continuation chunk with no transmission in progress",
                ));
            }
            if !chunk.more_chunks {
                return Ok(Some(chunk)); // single-shot
            }
        }
        match &mut self.pending {
            None => {
                self.decoded_total = chunk.payload_decoded_len;
                self.chunks = 1;
                self.pending = Some(chunk);
                Ok(None)
            }
            Some(head) => {
                // Only a continuation chunk may continue a
                // transmission (proof round 4): a delete or a
                // fresh transmission arriving mid-stream was
                // swallowed as payload, its action/geometry
                // silently lost. Refuse and abandon, so the
                // caller can re-feed the chunk as its own
                // command if it still wants it.
                if !chunk.continuation {
                    self.abandon();
                    return Err(GraphicsError::Malformed(
                        "non-continuation kitty chunk during chunked transmission",
                    ));
                }
                // Continuation chunks carry only m= (and payload)
                // per spec; an id, if present, must agree.
                // proof21: a delete spec on a continuation was
                // swallowed as payload.
                if chunk.delete.is_some() {
                    self.abandon();
                    return Err(GraphicsError::Malformed(
                        "kitty continuation chunk carries a delete spec",
                    ));
                }
                if let (Some(a), Some(b)) = (head.image_id, chunk.image_id) {
                    if a != b {
                        self.abandon();
                        return Err(GraphicsError::Malformed(
                            "kitty chunk image id changed mid-transmission",
                        ));
                    }
                }
                self.chunks += 1;
                self.decoded_total = self.decoded_total.saturating_add(chunk.payload_decoded_len);
                if self.chunks > MAX_KITTY_CHUNKS || self.decoded_total > MAX_KITTY_TOTAL_BYTES {
                    let got = self.decoded_total as u64;
                    self.abandon();
                    return Err(GraphicsError::TooLarge {
                        what: "assembled kitty transmission",
                        limit: MAX_KITTY_TOTAL_BYTES as u64,
                        got,
                    });
                }
                head.payload_b64.push_str(&chunk.payload_b64);
                head.payload_decoded_len = self.decoded_total;
                if chunk.more_chunks {
                    Ok(None)
                } else {
                    let mut done = self.pending.take().expect("pending checked");
                    done.more_chunks = false;
                    self.chunks = 0;
                    self.decoded_total = 0;
                    // Validate the assembled whole like a single shot.
                    if done.is_transmission() && !done.compressed {
                        if let Some(expected) = done.expected_raw_bytes() {
                            if done.payload_decoded_len as u64 != expected {
                                return Err(GraphicsError::Malformed(
                                    "assembled kitty payload length does not match geometry",
                                ));
                            }
                        }
                    }
                    // Concatenated base64 must still be well-formed
                    // (padding only at the very end), and its
                    // recomputed length must be the length we
                    // accounted — not a forged field's claim.
                    if base64_decoded_len(&done.payload_b64)? != done.payload_decoded_len {
                        return Err(GraphicsError::Malformed(
                            "assembled kitty payload length mismatch",
                        ));
                    }
                    // proof21: validate the assembled whole
                    // like a single shot: payload smuggled
                    // onto a delete via continuations, and
                    // non-PNG f=100 payloads, assembled ready.
                    // Declared S= verified on the assembled
                    // whole (proof23), not just single-shot.
                    if let Some(declared) = done.declared_data_size {
                        if declared as usize != done.payload_decoded_len {
                            return Err(GraphicsError::Malformed(
                                "assembled kitty payload length does not match S=",
                            ));
                        }
                    }
                    validate_kitty_operands(&done, &std::collections::HashSet::new())?;
                    validate_png_payload(&done)?;
                    Ok(Some(done))
                }
            }
        }
    }
}

// ---------------------------------------------------------------- store

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredImage {
    pub id: u32,
    pub width: u32,
    pub height: u32,
    pub rgba_bytes: u64,
    pub cols: u32,
    pub rows: u32,
    pub z: i32,
    pub source: &'static str, // "sixel" | "kitty"
    last_used: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreReport {
    pub stored_id: Option<u32>,
    /// Ids evicted to make room (LRU first) — reported, never silent.
    pub evicted: Vec<u32>,
    pub total_bytes: u64,
    pub images: usize,
}

/// Bounded image registry with LRU eviction. The renderer owns
/// pixels; this owns the accounting that keeps a hostile (or
/// merely enthusiastic) program from exhausting memory.
#[derive(Debug)]
pub struct ImageStore {
    images: Vec<StoredImage>,
    budget_bytes: u64,
    clock: u64,
    next_auto_id: u32,
}

impl Default for ImageStore {
    fn default() -> Self {
        Self::new(DEFAULT_STORE_BUDGET_BYTES)
    }
}

impl ImageStore {
    pub fn new(budget_bytes: u64) -> Self {
        Self {
            images: Vec::new(),
            budget_bytes,
            clock: 0,
            next_auto_id: 1,
        }
    }
    pub fn len(&self) -> usize {
        self.images.len()
    }
    pub fn is_empty(&self) -> bool {
        self.images.is_empty()
    }
    pub fn total_bytes(&self) -> u64 {
        self.images.iter().map(|i| i.rgba_bytes).sum()
    }
    pub fn get(&self, id: u32) -> Option<&StoredImage> {
        self.images.iter().find(|i| i.id == id)
    }
    pub fn ids(&self) -> Vec<u32> {
        self.images.iter().map(|i| i.id).collect()
    }

    fn alloc_id(&mut self) -> u32 {
        loop {
            let id = self.next_auto_id;
            self.next_auto_id = self.next_auto_id.wrapping_add(1).max(1);
            if self.get(id).is_none() {
                return id;
            }
        }
    }

    /// Insert (or replace) an image, evicting LRU entries until
    /// both budgets fit. Refuses a single image larger than the
    /// whole budget instead of evicting everything for it.
    pub fn insert(
        &mut self,
        id: Option<u32>,
        width: u32,
        height: u32,
        cols: u32,
        rows: u32,
        z: i32,
        source: &'static str,
    ) -> Result<StoreReport, GraphicsError> {
        check_dim(width, height)?;
        // Placement/source/id are refused outside their
        // domains, not clamped into a footprint or label
        // the caller did not ask for (proof 14).
        if cols == 0 || cols > MAX_PLACEMENT_CELLS || rows == 0 || rows > MAX_PLACEMENT_CELLS {
            return Err(GraphicsError::Malformed("placement cells out of range"));
        }
        if !matches!(source, "sixel" | "kitty") {
            return Err(GraphicsError::Malformed("unknown image source"));
        }
        if id == Some(0) {
            return Err(GraphicsError::Malformed("image id 0 is reserved"));
        }
        if z.unsigned_abs() > 1_000_000 {
            return Err(GraphicsError::Malformed("image z out of range"));
        }
        let rgba = width as u64 * height as u64 * 4;
        if rgba > self.budget_bytes {
            return Err(GraphicsError::TooLarge {
                what: "image vs store budget",
                limit: self.budget_bytes,
                got: rgba,
            });
        }
        let id = id.unwrap_or_else(|| self.alloc_id());
        self.images.retain(|i| i.id != id); // replace same id
        let mut evicted = Vec::new();
        while self.images.len() >= MAX_STORED_IMAGES
            || self.total_bytes().saturating_add(rgba) > self.budget_bytes
        {
            let Some(lru) = self.images.iter().min_by_key(|i| i.last_used).map(|i| i.id) else {
                break;
            };
            self.images.retain(|i| i.id != lru);
            evicted.push(lru);
        }
        self.clock += 1;
        self.images.push(StoredImage {
            id,
            width,
            height,
            rgba_bytes: rgba,
            cols,
            rows,
            z,
            source,
            last_used: self.clock,
        });
        Ok(StoreReport {
            stored_id: Some(id),
            evicted,
            total_bytes: self.total_bytes(),
            images: self.images.len(),
        })
    }

    pub fn touch(&mut self, id: u32) -> bool {
        self.clock += 1;
        let clock = self.clock;
        match self.images.iter_mut().find(|i| i.id == id) {
            Some(img) => {
                img.last_used = clock;
                true
            }
            None => false,
        }
    }

    /// Apply a kitty delete spec. Returns how many were removed.
    /// Specs this layer cannot resolve spatially (cursor, cell,
    /// rect) remove nothing and say so via `0` — the window,
    /// which knows placement positions, resolves those.
    pub fn delete(&mut self, cmd: &KittyCommand) -> usize {
        // A delete spec riding a transmit/query/put command
        // must not clear the store (proof 17).
        if cmd.action != KittyAction::Delete {
            return 0;
        }
        // Lowercase specs delete placements only; uppercase
        // also frees image data. This store holds data, not
        // placements, so a placement-only delete removes
        // nothing here (proof 18: d=a/d=i destroyed data).
        let frees = cmd.delete_frees || cmd.delete == Some(KittyDelete::AllFree);
        if !frees {
            return 0;
        }
        let before = self.images.len();
        match cmd.delete {
            Some(KittyDelete::All) | Some(KittyDelete::AllFree) => self.images.clear(),
            Some(KittyDelete::ById) => {
                if let Some(id) = cmd.image_id {
                    self.images.retain(|i| i.id != id);
                }
            }
            Some(KittyDelete::ByZ) => self.images.retain(|i| i.z != cmd.z),
            _ => return 0,
        }
        before - self.images.len()
    }

    /// Images whose placement intersects a `cols`x`rows` viewport
    /// footprint budget — a cheap "what would redraw cost" probe.
    pub fn summary(&self) -> String {
        format!(
            "{} image(s), {} KiB retained of {} KiB budget",
            self.images.len(),
            self.total_bytes() / 1024,
            self.budget_bytes / 1024
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sixel_basic_extent_and_colors() {
        // 2 bands, widest row 4 columns, one RGB colour.
        let img = parse_sixel(b"0;0;0q\"1;1;4;12#0;2;100;0;0#0~~@@-~~").unwrap();
        assert_eq!((img.width, img.height), (4, 12));
        assert_eq!(img.claimed, Some((4, 12)));
        assert_eq!(img.bands, 2);
        assert_eq!(img.color(0).unwrap().r, 255);
        assert_eq!(img.rgba_bytes(), 4 * 12 * 4);
    }

    #[test]
    fn sixel_repeat_and_carriage_return() {
        let img = parse_sixel(b"q!10~-~~$~~~").unwrap();
        assert_eq!(img.width, 10);
        assert_eq!(img.height, 12);
        assert_eq!(img.data_columns, 15);
    }

    #[test]
    fn sixel_hls_color() {
        let img = parse_sixel(b"q#1;1;0;50;100~").unwrap();
        let c = img.color(1).unwrap();
        assert_eq!((c.r, c.g, c.b), (255, 0, 0));
    }

    #[test]
    fn sixel_hostile_claims_refused() {
        assert!(parse_sixel(b"q\"1;1;60000;60000~").is_err());
        assert!(parse_sixel(b"q!999999~").is_err());
        assert!(parse_sixel(b"q#0;2;101;0;0~").is_err());
        assert!(parse_sixel(b"q\x1b[31m~").is_err());
        assert!(parse_sixel(b"").is_err());
        assert!(parse_sixel(b"q#0;2;1;2").is_err()); // partial colour
        assert!(parse_sixel(b"q!0~").is_err());
        assert!(parse_sixel(&vec![b'~'; MAX_SIXEL_BYTES + 1]).is_err());
    }

    #[test]
    fn sixel_bare_data_and_transparent() {
        let img = parse_sixel(b"0;1;0q~~").unwrap();
        assert!(img.transparent_background);
        let bare = parse_sixel(b"~~~").unwrap();
        assert_eq!(bare.width, 3);
        // 'q' as data (0x12) when header is not numeric.
        let with_q = parse_sixel(b"#0q~").unwrap();
        assert_eq!(with_q.width, 2);
    }

    #[test]
    fn kitty_transmit_display_rgba() {
        // 1x1 RGBA = 4 bytes = "AAAAAA=="
        let cmd = parse_kitty(b"Ga=T,f=32,s=1,v=1,i=7;AAAAAA==").unwrap();
        assert_eq!(cmd.action, KittyAction::TransmitDisplay);
        assert_eq!(cmd.image_id, Some(7));
        assert_eq!(cmd.payload_decoded_len, 4);
        assert_eq!(cmd.expected_raw_bytes(), Some(4));
    }

    #[test]
    fn kitty_rejects_bad_geometry_and_payload() {
        // 2x2 RGBA needs 16 bytes, payload is 4.
        assert!(parse_kitty(b"Ga=T,s=2,v=2;AAAAAA==").is_err());
        assert!(parse_kitty(b"Ga=T,f=32;AAAAAA==").is_err()); // no dims
        assert!(parse_kitty(b"Ga=T,s=99999,v=1;AAAA").is_err());
        assert!(parse_kitty(b"Ga=T,s=1,v=1;AAA!").is_err()); // b64 alphabet
        assert!(parse_kitty(b"Ga=T,s=1,v=1,s=1;AAAAAA==").is_err()); // dup key
        assert!(parse_kitty(b"Xa=T;AAAA").is_err()); // not _G
        assert!(parse_kitty(b"Ga=Z;AAAA").is_err()); // unknown action
        assert!(parse_kitty(b"Ga=T,f=8,s=1,v=1;AAAA").is_err()); // format
    }

    #[test]
    fn kitty_delete_and_quiet() {
        let cmd = parse_kitty(b"Ga=d,d=I,i=3,q=1").unwrap();
        assert_eq!(cmd.delete, Some(KittyDelete::ById));
        assert!(cmd.delete_frees);
        assert_eq!(kitty_response(&cmd, Ok(())), None); // q=1 hides OK
        let err = GraphicsError::Malformed("x");
        assert!(kitty_response(&cmd, Err(&err)).is_some());
        let cmd2 = parse_kitty(b"Ga=q,i=9,q=2").unwrap();
        assert_eq!(kitty_response(&cmd2, Ok(())), None);
        let cmd3 = parse_kitty(b"Ga=q,i=9").unwrap();
        let reply = kitty_response(&cmd3, Ok(())).unwrap();
        assert_eq!(reply, b"\x1b_Gi=9;OK\x1b\\");
    }

    #[test]
    fn kitty_chunked_assembly() {
        let mut asm = KittyAssembler::new();
        // 2x1 RGBA = 8 bytes: "AAAAAAAA" (6) + "AAA=" (2)
        let c1 = parse_kitty(b"Ga=T,s=2,v=1,i=5,m=1;AAAAAAAA").unwrap();
        assert!(asm.feed(c1).unwrap().is_none());
        assert!(asm.in_progress());
        let c2 = parse_kitty(b"Gm=0;AAA=").unwrap();
        let done = asm.feed(c2).unwrap().unwrap();
        assert_eq!(done.payload_decoded_len, 8);
        assert_eq!(done.image_id, Some(5));
        assert!(!asm.in_progress());
    }

    #[test]
    fn kitty_chunk_id_change_abandons() {
        let mut asm = KittyAssembler::new();
        let c1 = parse_kitty(b"Ga=T,s=2,v=1,i=5,m=1;AAAAAAAA").unwrap();
        asm.feed(c1).unwrap();
        // Continuation chunks carry only m= (proof25): an
        // id operand is refused at parse, and a forged one
        // abandons the assembly at feed.
        assert!(parse_kitty(b"Gi=6,m=0;AAA=").is_err());
        let mut c2 = parse_kitty(b"Gm=0;AAA=").unwrap();
        c2.image_id = Some(6);
        assert!(asm.feed(c2).is_err());
        assert!(!asm.in_progress());
    }

    #[test]
    fn base64_strictness() {
        assert_eq!(base64_decoded_len("").unwrap(), 0);
        assert_eq!(base64_decoded_len("TWFu").unwrap(), 3);
        assert_eq!(base64_decoded_len("TWE=").unwrap(), 2);
        assert_eq!(base64_decoded_len("TQ==").unwrap(), 1);
        assert!(base64_decoded_len("TQ").is_err());
        assert!(base64_decoded_len("T=Q=").is_err());
        assert!(base64_decoded_len("TW Fu").is_err());
        assert_eq!(base64_decode_capped("TWFu", 3).unwrap(), b"Man");
        assert!(base64_decode_capped("TWFu", 2).is_err());
    }

    #[test]
    fn png_probe() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0, 0, 0, 13]);
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]); // rest of IHDR
                                                 // Real IHDR CRC: the probe validates it (proof25).
        let crc = crate::grid_codec::crc32(&png[12..29]);
        png.extend_from_slice(&crc.to_be_bytes());
        assert_eq!(png_dimensions(&png), Some((640, 480)));
        assert_eq!(png_dimensions(b"not a png at all......"), None);
        assert_eq!(png_dimensions(&png[..10]), None);
    }

    #[test]
    fn placement_math() {
        assert_eq!(placement_cells(80, 34, 8, 17, None, None), (10, 2));
        assert_eq!(placement_cells(80, 34, 8, 17, Some(20), None), (20, 4));
        assert_eq!(placement_cells(80, 34, 8, 17, None, Some(1)), (5, 1));
        assert_eq!(placement_cells(1, 1, 8, 17, None, None), (1, 1));
        let (c, r) = placement_cells(8192, 8192, 1, 1, None, None);
        assert_eq!((c, r), (MAX_PLACEMENT_CELLS, MAX_PLACEMENT_CELLS));
    }

    #[test]
    fn store_eviction_and_delete() {
        let mut store = ImageStore::new(100 * 100 * 4 * 2); // two 100x100
        store.insert(Some(1), 100, 100, 10, 5, 0, "kitty").unwrap();
        store.insert(Some(2), 100, 100, 10, 5, -1, "kitty").unwrap();
        store.touch(1);
        let report = store.insert(Some(3), 100, 100, 10, 5, 0, "sixel").unwrap();
        assert_eq!(report.evicted, vec![2]); // LRU, 1 was touched
        assert_eq!(store.len(), 2);
        // Single image over budget refused, store unchanged.
        assert!(store
            .insert(Some(4), 1000, 1000, 10, 5, 0, "kitty")
            .is_err());
        assert_eq!(store.len(), 2);
        let del_z = parse_kitty(b"Ga=d,d=z,z=-1").unwrap();
        assert_eq!(store.delete(&del_z), 0); // z=-1 already evicted
                                             // Lowercase d=a deletes placements only; d=A frees
                                             // the data this store holds (proof 18).
        let del_placements = parse_kitty(b"Ga=d,d=a").unwrap();
        assert_eq!(store.delete(&del_placements), 0);
        assert_eq!(store.len(), 2);
        let del_all = parse_kitty(b"Ga=d,d=A").unwrap();
        assert_eq!(store.delete(&del_all), 2);
        assert!(store.is_empty());
    }

    #[test]
    fn store_replace_same_id() {
        let mut store = ImageStore::default();
        store.insert(Some(9), 10, 10, 2, 1, 0, "kitty").unwrap();
        let r = store.insert(Some(9), 20, 20, 3, 2, 0, "kitty").unwrap();
        assert!(r.evicted.is_empty());
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(9).unwrap().width, 20);
        let auto = store.insert(None, 4, 4, 1, 1, 0, "sixel").unwrap();
        assert!(auto.stored_id.is_some());
        assert!(store.summary().contains("image"));
    }
}
