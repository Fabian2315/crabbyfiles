//! Cross-protocol inline-image planning + iTerm2 OSC 1337
//! (Leap-10).
//!
//! `graphics.rs` (Leap-7) parses and bounds sixel and kitty
//! payloads, but three gaps remained:
//!
//! 1. **iTerm2 inline images** (`OSC 1337 ; File=…`) — the third
//!    protocol in the wild — had no parser at all, including its
//!    multipart form and its cell/px/percent dimension grammar.
//! 2. **Choosing** a protocol for an image given what the
//!    terminal supports, and **sizing** it into a viewport
//!    (aspect preservation, percent-of-viewport, no-upscale
//!    policy, cell rounding), was open-coded nowhere and
//!    therefore would have been open-coded everywhere.
//! 3. **Wire cost**: base64 inflation and kitty chunk counts
//!    decide whether an image is a redraw or a stall; a planner
//!    should say so before bytes move.
//!
//! Everything is pure planning: no decoding beyond the bounded
//! base64 length arithmetic `graphics.rs` already provides, no
//! rendering, no I/O. Filenames from OSC 1337 are untrusted
//! (they arrive from program output and have been used for path
//! traversal in real terminals), so they are reduced to a safe
//! basename or refused.

use crate::graphics::{base64_decode_capped, base64_decoded_len, MAX_IMAGE_DIM, MAX_IMAGE_PIXELS};

/// Whole OSC 1337 payload cap (args + base64).
pub const MAX_OSC1337_BYTES: usize = 16 * 1024 * 1024;
/// Decoded image cap, matching the kitty assembled cap.
pub const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Filename characters retained after sanitising.
pub const MAX_FILENAME_CHARS: usize = 128;
/// Most OSC 1337 arguments accepted (proof 17: unknown keys
/// were ignored without a count cap, so a flood of distinct
/// keys was quadratic duplicate-scan work).
pub const MAX_ITERM2_ARGS: usize = 32;
/// Kitty chunk payload size (base64 chars) per APC.
pub const KITTY_CHUNK_CHARS: usize = 4096;
/// Viewport cell cap per axis for planning.
pub const MAX_VIEWPORT_CELLS: u32 = 1024;

/// Which inline-image protocol a plan targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageProtocol {
    Kitty,
    Sixel,
    ITerm2,
    /// No protocol: alt text / placeholder cells only.
    None,
}

impl ImageProtocol {
    pub fn name(self) -> &'static str {
        match self {
            ImageProtocol::Kitty => "kitty",
            ImageProtocol::Sixel => "sixel",
            ImageProtocol::ITerm2 => "iterm2",
            ImageProtocol::None => "none",
        }
    }
    /// Preference order when several are supported: kitty has
    /// placement ids and deletion, iTerm2 is simplest, sixel is
    /// palette-limited and band-quantised.
    pub fn preference() -> [ImageProtocol; 3] {
        [
            ImageProtocol::Kitty,
            ImageProtocol::ITerm2,
            ImageProtocol::Sixel,
        ]
    }
}

/// What the terminal supports, as booleans the caller derived
/// from `capabilities.rs` (query responses beat env claims).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSupport {
    pub kitty: bool,
    pub sixel: bool,
    pub iterm2: bool,
}

impl ProtocolSupport {
    pub fn supports(&self, protocol: ImageProtocol) -> bool {
        match protocol {
            ImageProtocol::Kitty => self.kitty,
            ImageProtocol::Sixel => self.sixel,
            ImageProtocol::ITerm2 => self.iterm2,
            ImageProtocol::None => true,
        }
    }
    pub fn choose(&self) -> ImageProtocol {
        ImageProtocol::preference()
            .into_iter()
            .find(|p| self.supports(*p))
            .unwrap_or(ImageProtocol::None)
    }
}

/// One axis of an iTerm2 dimension spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimension {
    Auto,
    Cells(u32),
    Pixels(u32),
    /// Percent of the viewport axis, 1..=100.
    Percent(u32),
}

impl Dimension {
    pub fn parse(text: &str) -> Result<Dimension, String> {
        // Exact grammar only: trimming, case-folding and
        // empty-as-Auto accepted spellings the OSC 1337
        // sequence never carries (proof 18).
        if text == "auto" {
            return Ok(Dimension::Auto);
        }
        if let Some(px) = text.strip_suffix("px") {
            let n = parse_canonical_u32(px)
                .ok_or_else(|| format!("bad pixel dimension ({} bytes)", text.len()))?;
            if n == 0 || n > MAX_IMAGE_DIM {
                return Err(format!(
                    "pixel dimension out of range ({} bytes)",
                    text.len()
                ));
            }
            return Ok(Dimension::Pixels(n));
        }
        if let Some(pct) = text.strip_suffix('%') {
            let n = parse_canonical_u32(pct)
                .ok_or_else(|| format!("bad percent dimension ({} bytes)", text.len()))?;
            if n == 0 || n > 100 {
                return Err(format!(
                    "percent dimension out of range ({} bytes)",
                    text.len()
                ));
            }
            return Ok(Dimension::Percent(n));
        }
        let n = parse_canonical_u32(text)
            .ok_or_else(|| format!("bad cell dimension ({} bytes)", text.len()))?;
        if n == 0 || n > MAX_VIEWPORT_CELLS {
            return Err(format!(
                "cell dimension out of range ({} bytes)",
                text.len()
            ));
        }
        Ok(Dimension::Cells(n))
    }
}

/// Canonical unsigned decimal (no sign/leading zeros).
fn parse_canonical_u32(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || raw.len() > 10
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

/// Parsed OSC 1337 `File=` arguments (payload sized, not kept
/// beyond its decoded length unless the caller asks).
#[derive(Clone, PartialEq, Eq)]
pub struct ITerm2Image {
    /// Sanitised basename, if a name was supplied.
    pub name: Option<String>,
    /// Declared `size=` (decoded bytes), if present.
    pub declared_size: Option<u64>,
    /// Actual decoded payload length, computed arithmetically.
    pub decoded_len: usize,
    pub width: Dimension,
    pub height: Dimension,
    pub preserve_aspect: bool,
    pub inline: bool,
    /// True for a `MultipartFile=` header (payload follows
    /// in `FilePart` chunks); a plain `File=` must carry its
    /// payload inline. The two were indistinguishable before.
    pub multipart: bool,
}

// Debug carries lengths only: the filename is
// program-controlled text (proof 18).
impl std::fmt::Debug for ITerm2Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ITerm2Image")
            .field("name_len", &self.name.as_ref().map(|n| n.len()))
            .field("declared_size", &self.declared_size)
            .field("decoded_len", &self.decoded_len)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("multipart", &self.multipart)
            .finish_non_exhaustive()
    }
}

/// Reduce an untrusted filename to a safe basename: strip any
/// directory components (both separators), controls, leading
/// dots, and cap length. `None` when nothing safe remains —
/// callers must not invent a name from hostile input.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    // Examined bound (proof 18): a name hiding past a flood
    // of stripped characters was scanned for whole.
    if raw.chars().take(8193).count() > 8192 {
        return None;
    }
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let out: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !crate::proof3::is_spoof_format(*c)
                && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .take(MAX_FILENAME_CHARS)
        .collect();
    // Leading dots/spaces and trailing dots/spaces are
    // stripped by Windows openers: `file.txt.` is
    // `file.txt` there, so the recorded name must be the
    // opened name (proof 18).
    let out = out
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' '])
        .to_string();
    if out.is_empty() {
        return None;
    }
    // Windows device names open devices, not files,
    // with any extension (proof 18).
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    if reserved {
        None
    } else {
        Some(out)
    }
}

/// Parse the argument+payload form after `OSC 1337 ;`:
/// `File=name=<b64>;size=N;width=…;height=…;inline=1:<base64>`.
/// Also accepts `MultipartFile=…` (same args, empty payload;
/// parts follow in later sequences) — reported via
/// `decoded_len == 0` and `inline` as given.
pub fn parse_iterm2(payload: &[u8]) -> Result<ITerm2Image, String> {
    if payload.len() > MAX_OSC1337_BYTES {
        return Err(format!(
            "OSC 1337 payload exceeds {MAX_OSC1337_BYTES} bytes"
        ));
    }
    let text = std::str::from_utf8(payload).map_err(|_| "OSC 1337 payload is not UTF-8")?;
    let (head, data) = text
        .split_once(':')
        .ok_or("OSC 1337 File sequence without ':' payload separator")?;
    let (args, multipart) = match head.strip_prefix("File=") {
        Some(args) => (args, false),
        None => match head.strip_prefix("MultipartFile=") {
            Some(args) => (args, true),
            None => return Err("not an OSC 1337 File sequence".into()),
        },
    };
    if args.is_empty() || args.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("bad OSC 1337 arguments".into());
    }
    if data != data.trim() {
        return Err("OSC 1337 payload has surrounding whitespace".into());
    }
    if multipart && !data.is_empty() {
        return Err("MultipartFile header carries a payload".into());
    }
    if !multipart && data.is_empty() {
        return Err("File sequence with empty payload".into());
    }
    let mut image = ITerm2Image {
        name: None,
        declared_size: None,
        decoded_len: 0,
        width: Dimension::Auto,
        height: Dimension::Auto,
        preserve_aspect: true,
        inline: false,
        multipart,
    };
    let mut seen: Vec<&str> = Vec::new();
    for pair in args.split(';') {
        if seen.len() >= MAX_ITERM2_ARGS {
            return Err(format!(
                "too many OSC 1337 arguments (cap {MAX_ITERM2_ARGS})"
            ));
        }
        if pair.is_empty() {
            return Err("empty OSC 1337 argument".into());
        }
        // Errors carry lengths, never the hostile pair/key/
        // value whole (proof 17: a multi-megabyte value was
        // copied into the error string).
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("bad OSC 1337 argument ({} bytes)", pair.len()))?;
        if key.is_empty() || key.len() > 64 || seen.contains(&key) {
            return Err(format!(
                "duplicate/empty/overlong OSC 1337 argument ({} bytes)",
                key.len()
            ));
        }
        seen.push(key);
        match key {
            "name" => {
                if value.is_empty() {
                    return Err("empty OSC 1337 name".into());
                }
                let decoded = base64_decode_capped(value, 1024)
                    .map_err(|e| format!("bad name encoding: {e:?}"))?;
                // Lossy decoding invented a filename from
                // invalid UTF-8; refuse instead.
                let raw = String::from_utf8(decoded)
                    .map_err(|_| "OSC 1337 name is not UTF-8".to_string())?;
                image.name =
                    Some(sanitize_filename(&raw).ok_or("OSC 1337 name has no safe basename")?);
            }
            "size" => {
                let canonical = !value.is_empty()
                    && value.len() <= 19
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && (value.len() == 1 || !value.starts_with('0'));
                if !canonical {
                    return Err(format!("bad size ({} bytes)", value.len()));
                }
                image.declared_size = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("bad size ({} bytes)", value.len()))?,
                );
            }
            "width" => {
                if value.is_empty() {
                    return Err("empty OSC 1337 width".into());
                }
                image.width = Dimension::parse(value)?;
            }
            "height" => {
                if value.is_empty() {
                    return Err("empty OSC 1337 height".into());
                }
                image.height = Dimension::parse(value)?;
            }
            // Booleans are exactly 0/1: "banana" previously
            // meant preserve-aspect true, "2" meant not inline.
            "preserveAspectRatio" => {
                image.preserve_aspect = parse_bool01(value, key)?;
            }
            "inline" => {
                image.inline = parse_bool01(value, key)?;
            }
            // Unknown keys are ignored (forward compatibility),
            // but a flood of them is not: args are already
            // bounded by the payload cap.
            _ => {}
        }
    }
    if !data.is_empty() {
        image.decoded_len = base64_decoded_len(data).map_err(|e| format!("bad payload: {e:?}"))?;
        if image.decoded_len > MAX_IMAGE_BYTES {
            return Err(format!("decoded image exceeds {MAX_IMAGE_BYTES} bytes"));
        }
    }
    if let Some(declared) = image.declared_size {
        if declared > MAX_IMAGE_BYTES as u64 {
            return Err("declared size exceeds image cap".into());
        }
        // A size that disagrees with the payload is how
        // truncating proxies and lying programs show up. For
        // multipart headers the check happens at finish(),
        // when the payload has actually arrived.
        if !multipart && declared != image.decoded_len as u64 {
            return Err(format!(
                "declared size {declared} != decoded length {}",
                image.decoded_len
            ));
        }
    }
    Ok(image)
}

fn parse_bool01(value: &str, key: &str) -> Result<bool, String> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!(
            "bad OSC 1337 boolean {key} ({} bytes)",
            value.len()
        )),
    }
}

/// Multipart accumulator: `MultipartFile` header, then
/// `FilePart=<base64>` chunks, then `FileEnd`. Bounded total;
/// a stream that exceeds the cap or ends without `FileEnd`
/// is dropped, mirroring the kitty assembler discipline.
#[derive(Clone, Default)]
pub struct ITerm2Assembler {
    header: Option<ITerm2Image>,
    encoded_chars: usize,
    padding: usize,
    ended: bool,
    poisoned: bool,
    parts: usize,
}

impl std::fmt::Debug for ITerm2Assembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ITerm2Assembler")
            .field("in_progress", &self.header.is_some())
            .field("encoded_chars", &self.encoded_chars)
            .field("parts", &self.parts)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

/// Most `FilePart` chunks in one multipart image.
pub const MAX_ITERM2_PARTS: usize = 4096;

impl ITerm2Assembler {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn begin(&mut self, header: ITerm2Image) {
        // A second begin (or a non-multipart header) does not
        // silently replace the assembly in progress: it
        // poisons it, so finish() refuses rather than
        // reporting whichever image happened to be last.
        // A forged header the parser could never emit
        // (traversal name, zero/huge dimensions, over-cap
        // declared size, pre-filled decoded_len) poisons it
        // too: finish() returned it as a ready image
        // (proof 18).
        let header_ok = header.multipart
            && header.decoded_len == 0
            && header
                .declared_size
                .is_none_or(|d| d <= MAX_IMAGE_BYTES as u64)
            && header
                .name
                .as_ref()
                .is_none_or(|n| sanitize_filename(n).as_deref() == Some(n.as_str()))
            && [header.width, header.height].iter().all(|dim| match dim {
                Dimension::Auto => true,
                Dimension::Cells(n) => (1..=MAX_VIEWPORT_CELLS).contains(n),
                Dimension::Pixels(n) => (1..=MAX_IMAGE_DIM).contains(n),
                Dimension::Percent(n) => (1..=100).contains(n),
            });
        if self.header.is_some() || !header_ok {
            self.poisoned = true;
        }
        if self.header.is_none() {
            self.header = Some(header);
            self.encoded_chars = 0;
            self.padding = 0;
            self.ended = false;
            self.parts = 0;
        }
    }
    pub fn push_part(&mut self, base64_part: &str) -> Result<(), String> {
        if self.header.is_none() {
            return Err("FilePart without MultipartFile header".into());
        }
        let fail = |this: &mut Self, msg: &str| -> String {
            // A failed part aborts the assembly: finishing
            // afterwards would report an image with the
            // failed part's data silently missing.
            this.header = None;
            this.poisoned = true;
            msg.to_string()
        };
        if self.ended {
            return Err(fail(self, "FilePart after base64 padding"));
        }
        if base64_part.is_empty() {
            return Err(fail(self, "empty FilePart"));
        }
        self.parts += 1;
        if self.parts > MAX_ITERM2_PARTS {
            return Err(fail(self, "too many FilePart chunks; image dropped"));
        }
        // Cap before content: a part past the remaining
        // budget is refused without scanning it whole
        // (proof 16).
        if base64_part.len() > MAX_OSC1337_BYTES.saturating_sub(self.encoded_chars) {
            return Err(fail(self, "multipart image exceeds cap; dropped"));
        }
        // Validate shape without decoding the whole stream.
        if let Err(e) = base64_decoded_len(base64_part) {
            return Err(fail(self, &format!("bad FilePart: {e:?}")));
        }
        self.padding = base64_part.bytes().filter(|b| *b == b'=').count();
        if self.padding > 0 {
            self.ended = true;
        }
        self.encoded_chars = self.encoded_chars.saturating_add(base64_part.len());
        if self.encoded_chars > MAX_OSC1337_BYTES {
            return Err(fail(self, "multipart image exceeds cap; dropped"));
        }
        Ok(())
    }
    /// Finish: returns the header with the exact decoded
    /// length (padding accounted), verifying the declared
    /// size when the header carried one.
    pub fn finish(&mut self) -> Result<ITerm2Image, String> {
        let poisoned = self.poisoned;
        self.poisoned = false;
        let mut header = self.header.take().ok_or("FileEnd without MultipartFile")?;
        let parts = self.parts;
        let encoded = self.encoded_chars;
        let padding = self.padding;
        self.encoded_chars = 0;
        self.padding = 0;
        self.ended = false;
        self.parts = 0;
        if poisoned {
            return Err("multipart assembly was aborted".into());
        }
        if parts == 0 {
            return Err("multipart image with no parts".into());
        }
        header.decoded_len = encoded / 4 * 3 - padding;
        if header.decoded_len > MAX_IMAGE_BYTES {
            return Err("multipart image exceeds decoded cap".into());
        }
        if let Some(declared) = header.declared_size {
            if declared != header.decoded_len as u64 {
                return Err(format!(
                    "declared size {declared} != decoded length {}",
                    header.decoded_len
                ));
            }
        }
        Ok(header)
    }
    pub fn abort(&mut self) {
        self.header = None;
        self.encoded_chars = 0;
        self.padding = 0;
        self.ended = false;
        self.poisoned = false;
        self.parts = 0;
    }
    pub fn in_progress(&self) -> bool {
        self.header.is_some()
    }
}

/// Inputs to [`plan_image`]. All sizes are caller-measured;
/// zero cell/viewport values are refused rather than guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageRequest {
    pub intrinsic_w_px: u32,
    pub intrinsic_h_px: u32,
    pub encoded_bytes: usize,
    pub cell_w_px: u32,
    pub cell_h_px: u32,
    pub viewport_cols: u32,
    pub viewport_rows: u32,
    pub want_width: Dimension,
    pub want_height: Dimension,
    pub preserve_aspect: bool,
    /// Refuse to scale past 100% (pixel-art / screenshot policy).
    pub allow_upscale: bool,
    pub support: ProtocolSupport,
}

impl Default for ImageRequest {
    fn default() -> Self {
        ImageRequest {
            intrinsic_w_px: 0,
            intrinsic_h_px: 0,
            encoded_bytes: 0,
            cell_w_px: 8,
            cell_h_px: 16,
            viewport_cols: 80,
            viewport_rows: 24,
            want_width: Dimension::Auto,
            want_height: Dimension::Auto,
            preserve_aspect: true,
            allow_upscale: false,
            support: ProtocolSupport::default(),
        }
    }
}

/// A sized, protocol-chosen image plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImagePlan {
    pub protocol: ImageProtocol,
    pub display_w_px: u32,
    pub display_h_px: u32,
    pub cols: u32,
    pub rows: u32,
    /// Display/intrinsic scale, permille (1000 = 100%).
    pub scale_permille: u32,
    /// Estimated bytes on the wire for the chosen protocol.
    pub wire_bytes: u64,
    /// Kitty APC chunks (1 for other protocols, 0 for None).
    pub chunks: u64,
    pub warnings: Vec<String>,
}

fn resolve_axis(want: Dimension, intrinsic_px: u32, cell_px: u32, viewport_cells: u32) -> u32 {
    match want {
        Dimension::Auto => intrinsic_px,
        Dimension::Cells(n) => n.saturating_mul(cell_px),
        Dimension::Pixels(n) => n,
        Dimension::Percent(n) => {
            // Percent of a 1-cell viewport floored to 0px
            // and planned Ok (proof 17); a requested axis
            // is at least one pixel.
            ((u64::from(viewport_cells) * u64::from(cell_px) * u64::from(n) / 100) as u32).max(1)
        }
    }
}

/// Plan one image. Refuses impossible geometry (zero intrinsic,
/// zero cell, oversize) and otherwise always returns a plan —
/// `protocol: None` with a warning when the terminal supports
/// nothing, so the caller renders alt text instead of hanging.
pub fn plan_image(request: &ImageRequest) -> Result<ImagePlan, String> {
    if request.intrinsic_w_px == 0 || request.intrinsic_h_px == 0 {
        return Err("intrinsic image size must be non-zero".into());
    }
    if request.intrinsic_w_px > MAX_IMAGE_DIM || request.intrinsic_h_px > MAX_IMAGE_DIM {
        return Err(format!("intrinsic size exceeds {MAX_IMAGE_DIM}px per axis"));
    }
    let pixels = u64::from(request.intrinsic_w_px) * u64::from(request.intrinsic_h_px);
    if pixels > MAX_IMAGE_PIXELS {
        return Err("intrinsic pixel count exceeds cap".into());
    }
    if request.cell_w_px == 0 || request.cell_h_px == 0 {
        return Err("cell size must be non-zero".into());
    }
    if request.viewport_cols == 0
        || request.viewport_rows == 0
        || request.viewport_cols > MAX_VIEWPORT_CELLS
        || request.viewport_rows > MAX_VIEWPORT_CELLS
    {
        return Err("viewport out of range".into());
    }
    if request.encoded_bytes > MAX_IMAGE_BYTES {
        return Err("encoded image exceeds cap".into());
    }
    // Intrinsic geometry with no encoded bytes planned a
    // displayable image with invented wire cost (proof
    // 18). Geometry-only planning stays available (the
    // agent facade has no encoded size), but the wire
    // estimate is honestly zero with a warning, below.
    // Forged dimensions bypass `Dimension::parse`'s domain:
    // zero/over-100% axes planned a 0px image as Ok.
    for dim in [request.want_width, request.want_height] {
        let valid = match dim {
            Dimension::Auto => true,
            // Same caps Dimension::parse enforces; a forged
            // Cells(u32::MAX) previously planned a
            // multi-megapixel display "inside" the viewport.
            Dimension::Cells(n) => (1..=MAX_VIEWPORT_CELLS).contains(&n),
            Dimension::Pixels(n) => (1..=MAX_IMAGE_DIM).contains(&n),
            Dimension::Percent(n) => (1..=100).contains(&n),
        };
        if !valid {
            return Err("requested image dimension out of range".into());
        }
    }
    if request.cell_w_px > MAX_IMAGE_DIM || request.cell_h_px > MAX_IMAGE_DIM {
        return Err("cell size out of range".into());
    }

    let mut warnings = Vec::new();
    let max_w_px = request.viewport_cols.saturating_mul(request.cell_w_px);
    let max_h_px = request.viewport_rows.saturating_mul(request.cell_h_px);
    let mut w = resolve_axis(
        request.want_width,
        request.intrinsic_w_px,
        request.cell_w_px,
        request.viewport_cols,
    );
    let mut h = resolve_axis(
        request.want_height,
        request.intrinsic_h_px,
        request.cell_h_px,
        request.viewport_rows,
    );
    if request.preserve_aspect {
        // If only one axis was specified, derive the other; if
        // both were, fit inside the box.
        let iw = u64::from(request.intrinsic_w_px);
        let ih = u64::from(request.intrinsic_h_px);
        match (request.want_width, request.want_height) {
            (Dimension::Auto, Dimension::Auto) => {}
            (_, Dimension::Auto) => {
                h = ((u64::from(w) * ih).div_ceil(iw)).max(1) as u32;
            }
            (Dimension::Auto, _) => {
                w = ((u64::from(h) * iw).div_ceil(ih)).max(1) as u32;
            }
            _ => {
                // Fit inside the box with exact rational
                // arithmetic: the permille scale floored to
                // 1 and yielded 8x8 for a requested 1x1 box
                // (proof 17).
                if u64::from(w) * ih <= u64::from(h) * iw {
                    h = ((ih * u64::from(w)) / iw).max(1) as u32;
                } else {
                    w = ((iw * u64::from(h)) / ih).max(1) as u32;
                }
            }
        }
    }
    if !request.allow_upscale && (w > request.intrinsic_w_px || h > request.intrinsic_h_px) {
        // Clamp by the larger overshoot so aspect survives.
        let over_w = u64::from(w) * 1000 / u64::from(request.intrinsic_w_px);
        let over_h = u64::from(h) * 1000 / u64::from(request.intrinsic_h_px);
        let over = over_w.max(over_h).max(1001);
        w = ((u64::from(w) * 1000) / over).max(1) as u32;
        h = ((u64::from(h) * 1000) / over).max(1) as u32;
        warnings.push("upscale refused; clamped to intrinsic size".into());
    }
    if w > max_w_px || h > max_h_px {
        // Exact rational shrink by the limiting axis: the
        // permille scale floored to 1 for very large requests
        // and left the plan thousands of pixels past the
        // viewport it claimed to fit.
        let (num, den) = if u64::from(max_w_px) * u64::from(h.max(1))
            <= u64::from(max_h_px) * u64::from(w.max(1))
        {
            (u64::from(max_w_px), u64::from(w.max(1)))
        } else {
            (u64::from(max_h_px), u64::from(h.max(1)))
        };
        w = ((u64::from(w) * num) / den).max(1) as u32;
        h = ((u64::from(h) * num) / den).max(1) as u32;
        warnings.push("shrunk to fit viewport".into());
    }
    let cols = w
        .div_ceil(request.cell_w_px)
        .clamp(1, request.viewport_cols);
    let rows = h
        .div_ceil(request.cell_h_px)
        .clamp(1, request.viewport_rows);
    let scale_permille =
        (u64::from(w) * 1000 / u64::from(request.intrinsic_w_px)).min(u32::MAX as u64) as u32;

    let protocol = request.support.choose();
    if request.encoded_bytes == 0 && protocol != ImageProtocol::None {
        warnings.push("encoded size unknown; wire estimate is zero".into());
    }
    if protocol == ImageProtocol::None {
        warnings.push("no inline-image protocol supported; alt text only".into());
    }
    let (wire_bytes, chunks) = if request.encoded_bytes == 0 {
        (0, 0)
    } else {
        wire_cost(protocol, request.encoded_bytes, w, h)
    };
    if protocol == ImageProtocol::Sixel && request.encoded_bytes > 0 {
        warnings.push("sixel is palette-limited; colours will quantise".into());
    }
    Ok(ImagePlan {
        protocol,
        display_w_px: w,
        display_h_px: h,
        cols,
        rows,
        scale_permille,
        wire_bytes,
        chunks,
        warnings,
    })
}

/// Estimated wire bytes per protocol. Kitty/iTerm2 carry base64
/// (4/3 inflation) plus per-chunk framing; sixel carries roughly
/// one byte per six-pixel column-band plus colour definitions,
/// estimated from display geometry. Estimates are labelled as
/// such in summaries; they size stalls, not bills.
pub fn wire_cost(
    protocol: ImageProtocol,
    encoded_bytes: usize,
    display_w_px: u32,
    display_h_px: u32,
) -> (u64, u64) {
    // Domain honesty (proof 19): zero encoded bytes cost
    // nothing (the planner reports (0, 0) + warning), and
    // sizes/geometry plan_image would refuse saturate
    // instead of returning a plausible finite estimate.
    if matches!(protocol, ImageProtocol::None) {
        return (0, 0);
    }
    if display_w_px > MAX_IMAGE_DIM || display_h_px > MAX_IMAGE_DIM {
        return (u64::MAX, u64::MAX);
    }
    // Sixel cost is geometry-derived, so encoded_bytes is
    // not its domain; base64 protocols with no encoded
    // bytes cost nothing, and over-cap encoded sizes
    // saturate.
    if !matches!(protocol, ImageProtocol::Sixel) {
        if encoded_bytes == 0 {
            return (0, 0);
        }
        if encoded_bytes > MAX_IMAGE_BYTES {
            return (u64::MAX, u64::MAX);
        }
    }
    // Saturating throughout: forged extremes must not
    // overflow-panic or wrap to a small estimate.
    let base64_chars = (encoded_bytes as u64).div_ceil(3).saturating_mul(4);
    match protocol {
        ImageProtocol::None => (0, 0),
        ImageProtocol::ITerm2 => (base64_chars.saturating_add(64), 1),
        ImageProtocol::Kitty => {
            let chunks = base64_chars.div_ceil(KITTY_CHUNK_CHARS as u64).max(1);
            (
                base64_chars.saturating_add(chunks.saturating_mul(32)),
                chunks,
            )
        }
        ImageProtocol::Sixel => {
            let bands = u64::from(display_h_px).div_ceil(6);
            (
                u64::from(display_w_px)
                    .saturating_mul(bands)
                    .saturating_add(1024),
                1,
            )
        }
    }
}

/// Content-light summary (geometry and protocol; never the
/// filename, which is program-controlled text).
pub fn summary(plan: &ImagePlan) -> String {
    let mut out = format!(
        "image plan: {} {}x{}px in {}x{} cells at {} permille, ~{} wire byte(s) in {} chunk(s)",
        plan.protocol.name(),
        plan.display_w_px,
        plan.display_h_px,
        plan.cols,
        plan.rows,
        plan.scale_permille,
        plan.wire_bytes,
        plan.chunks
    );
    // Forged warnings are not echoed: count only, like
    // every other summary surface (proof 17).
    if !plan.warnings.is_empty() {
        out.push_str(&format!("; {} warning(s)", plan.warnings.len().min(99)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(text: &str) -> String {
        // Tiny encoder for fixtures (test-only).
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = text.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                TABLE[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn dimension_grammar() {
        assert_eq!(Dimension::parse("auto"), Ok(Dimension::Auto));
        assert_eq!(Dimension::parse("40"), Ok(Dimension::Cells(40)));
        assert_eq!(Dimension::parse("320px"), Ok(Dimension::Pixels(320)));
        assert_eq!(Dimension::parse("50%"), Ok(Dimension::Percent(50)));
        assert!(Dimension::parse("0").is_err());
        assert!(Dimension::parse("101%").is_err());
        assert!(Dimension::parse("-5").is_err());
        assert!(Dimension::parse("10em").is_err());
    }

    #[test]
    fn parses_iterm2_file() {
        let payload = format!(
            "File=name={};size=5;width=40;height=50%;inline=1:{}",
            b64("../../etc/passwd.png"),
            b64("hello")
        );
        let image = parse_iterm2(payload.as_bytes()).expect("parse");
        assert_eq!(image.name.as_deref(), Some("passwd.png"));
        assert_eq!(image.decoded_len, 5);
        assert_eq!(image.width, Dimension::Cells(40));
        assert_eq!(image.height, Dimension::Percent(50));
        assert!(image.inline && image.preserve_aspect);
    }

    #[test]
    fn iterm2_size_mismatch_refused() {
        let payload = format!("File=size=999;inline=1:{}", b64("hello"));
        assert!(parse_iterm2(payload.as_bytes()).is_err());
        assert!(parse_iterm2(b"SetUserVar=x=1").is_err());
        assert!(parse_iterm2(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn filename_sanitising() {
        assert_eq!(sanitize_filename("a/b\\c.png").as_deref(), Some("c.png"));
        assert_eq!(sanitize_filename("...hidden").as_deref(), Some("hidden"));
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("/"), None);
        assert_eq!(sanitize_filename("a:b*c?.png").as_deref(), Some("abc.png"));
    }

    #[test]
    fn multipart_assembler_bounds() {
        let header = parse_iterm2(b"MultipartFile=inline=1:").expect("header");
        let mut assembler = ITerm2Assembler::new();
        assert!(assembler.push_part(&b64("x")).is_err());
        assembler.begin(header);
        assembler.push_part(&b64("hello")).expect("part");
        let done = assembler.finish().expect("finish");
        assert!(done.decoded_len >= 3);
        assert!(!assembler.in_progress());
        assert!(assembler.finish().is_err());
    }

    fn request() -> ImageRequest {
        ImageRequest {
            intrinsic_w_px: 800,
            intrinsic_h_px: 600,
            encoded_bytes: 90_000,
            support: ProtocolSupport {
                kitty: true,
                sixel: true,
                iterm2: true,
            },
            ..Default::default()
        }
    }

    #[test]
    fn plan_prefers_kitty_and_fits_viewport() {
        // 800x600 into 80x24 cells of 8x16 = 640x384 px box.
        let plan = plan_image(&request()).expect("plan");
        assert_eq!(plan.protocol, ImageProtocol::Kitty);
        assert!(plan.display_w_px <= 640 && plan.display_h_px <= 384);
        assert!(plan.cols <= 80 && plan.rows <= 24);
        assert!(plan.warnings.iter().any(|w| w.contains("viewport")));
        assert!(plan.chunks > 1, "90KB base64 must chunk");
    }

    #[test]
    fn plan_percent_and_cells() {
        let mut req = request();
        req.want_width = Dimension::Percent(50); // 320px
        let plan = plan_image(&req).expect("plan");
        assert_eq!(plan.display_w_px, 320);
        assert_eq!(plan.display_h_px, 240, "aspect derived");
        assert_eq!(plan.cols, 40);
    }

    #[test]
    fn plan_no_upscale_and_no_protocol() {
        let mut req = request();
        req.intrinsic_w_px = 80;
        req.intrinsic_h_px = 60;
        req.want_width = Dimension::Cells(40); // 320px = 4x upscale
        req.support = ProtocolSupport::default();
        let plan = plan_image(&req).expect("plan");
        assert_eq!(plan.protocol, ImageProtocol::None);
        assert!(plan.display_w_px <= 80);
        assert_eq!(plan.wire_bytes, 0);
        assert!(plan.warnings.iter().any(|w| w.contains("upscale")));
        assert!(plan.warnings.iter().any(|w| w.contains("alt text")));
    }

    #[test]
    fn plan_refuses_impossible() {
        let mut req = request();
        req.intrinsic_w_px = 0;
        assert!(plan_image(&req).is_err());
        let mut req = request();
        req.cell_w_px = 0;
        assert!(plan_image(&req).is_err());
        let mut req = request();
        req.intrinsic_w_px = MAX_IMAGE_DIM + 1;
        assert!(plan_image(&req).is_err());
    }

    #[test]
    fn wire_cost_shapes() {
        let (bytes, chunks) = wire_cost(ImageProtocol::Kitty, 3000, 100, 100);
        assert_eq!(chunks, 1);
        assert!(bytes >= 4000);
        let (sixel, _) = wire_cost(ImageProtocol::Sixel, 0, 600, 60);
        assert_eq!(sixel, 600 * 10 + 1024);
        assert_eq!(wire_cost(ImageProtocol::None, 100, 10, 10), (0, 0));
    }

    #[test]
    fn summary_has_no_filename() {
        let plan = plan_image(&request()).expect("plan");
        let text = summary(&plan);
        assert!(text.contains("kitty"));
        assert!(!text.contains(".png"));
    }
}
