//! Screenshot capture: full-screen and active-window, Linux-first.
//!
//! Backends, in `auto` order:
//! - Wayland (`WAYLAND_DISPLAY` set): xdg-desktop-portal
//!   `org.freedesktop.portal.Screenshot` over the session bus
//!   (pure-Rust D-Bus). The compositor/portal owns consent and the
//!   actual grab; we subscribe to the Request `Response` signal
//!   before calling, then copy the returned file URI into the
//!   screenshot directory. Window mode asks the portal for its
//!   interactive picker (window/area choice is the portal's UI).
//! - X11 (`DISPLAY` set): direct libX11 FFI `XGetImage` on the
//!   root window (full) or `_NET_ACTIVE_WINDOW` (window), pixels
//!   converted through the image's channel masks, saved with the
//!   shell's own PNG encoder.
//! - Neither: an honest error. The shell UI falls back to saving
//!   its own framebuffer and labels it as such.
//!
//! `CRABBY_SCREENSHOT_BACKEND=portal|x11|auto` forces a backend.

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    FullScreen,
    ActiveWindow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Portal,
    X11,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaptureOutcome {
    pub path: PathBuf,
    pub backend: Backend,
    pub width: u32,
    pub height: u32,
}

pub fn select_backend(
    forced: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> Result<Backend, String> {
    match forced.map(str::trim) {
        Some("portal") => Ok(Backend::Portal),
        Some("x11") => Ok(Backend::X11),
        Some("auto") | Some("") | None => {
            if wayland_display.is_some_and(|s| !s.is_empty()) {
                Ok(Backend::Portal)
            } else if display.is_some_and(|s| !s.is_empty()) {
                Ok(Backend::X11)
            } else {
                Err("no WAYLAND_DISPLAY or DISPLAY; cannot capture the screen".into())
            }
        }
        Some(other) => Err(format!(
            "unknown CRABBY_SCREENSHOT_BACKEND={other} (portal|x11|auto)"
        )),
    }
}

fn env_backend() -> Result<Backend, String> {
    select_backend(
        std::env::var("CRABBY_SCREENSHOT_BACKEND").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
    )
}

/// Capture and save into `dir` (created if needed), never
/// overwriting an existing screenshot.
pub fn capture_to_file(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    match env_backend()? {
        Backend::Portal => portal_capture(mode, dir, unix_secs, offset_secs),
        Backend::X11 => x11_capture(mode, dir, unix_secs, offset_secs),
    }
}

// ----- pure pixel helpers (unit-tested) -----

fn channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max = mask >> shift;
    let v = (pixel & mask) >> shift;
    if max == 0 {
        0
    } else {
        ((v as u64 * 255 + max as u64 / 2) / max as u64) as u8
    }
}

/// Convert raw XImage-style pixels (32bpp, or 24bpp packed in
/// `bytes_per_line` rows) to ARGB `0xAARRGGBB` via channel masks.
pub fn convert_pixels(
    data: &[u8],
    width: u32,
    height: u32,
    bytes_per_line: usize,
    bits_per_pixel: u32,
    masks: (u32, u32, u32),
    little_endian: bool,
) -> Vec<u32> {
    // Hostile geometry (broken/hostile X server, direct
    // caller): absurd dimensions, an unsupported depth, a
    // stride that cannot hold one row, or a buffer too short
    // for the claimed image are corrupt — return empty
    // rather than panicking on shift/offset arithmetic,
    // reserving width*height up front, or fabricating black
    // pixels for missing data. 16384x16384 is far beyond any
    // real framebuffer this converts.
    const MAX_PIXELS: u64 = 16384 * 16384;
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_PIXELS || !matches!(bits_per_pixel, 8 | 16 | 24 | 32) {
        return Vec::new();
    }
    let bytes_pp = (bits_per_pixel / 8).max(1) as usize;
    let row_bytes = (width as usize).checked_mul(bytes_pp);
    let needed = match (row_bytes, height) {
        (Some(row), h) if h > 0 && bytes_per_line >= row => (h as usize - 1)
            .checked_mul(bytes_per_line)
            .and_then(|n| n.checked_add(row)),
        (Some(_), 0) => Some(0),
        _ => None,
    };
    if needed.map_or(true, |n| data.len() < n) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(pixels as usize);
    for y in 0..height as usize {
        for x in 0..width as usize {
            let off = y * bytes_per_line + x * bytes_pp;
            let mut raw: u32 = 0;
            for i in 0..bytes_pp.min(4) {
                let b = data.get(off + i).copied().unwrap_or(0) as u32;
                if little_endian {
                    raw |= b << (8 * i);
                } else {
                    raw |= b << (8 * (bytes_pp - 1 - i));
                }
            }
            let (r, g, b) = (
                channel(raw, masks.0),
                channel(raw, masks.1),
                channel(raw, masks.2),
            );
            // Alpha: whatever bits remain above depth-24 images is
            // padding (often 0); only trust it at 32bpp when the
            // top byte is non-zero somewhere is unknowable per
            // pixel, so screenshots are opaque by definition.
            out.push(0xff00_0000 | (r as u32) << 16 | (g as u32) << 8 | b as u32);
        }
    }
    out
}

/// Crop ARGB pixels to a region, clamped to the image.
pub fn crop_pixels(
    pixels: &[u32],
    width: u32,
    height: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) -> (Vec<u32>, u32, u32) {
    // A slice shorter than width*height is corrupt input,
    // not a smaller image: slicing rows out of it panicked.
    if (pixels.len() as u64) < u64::from(width) * u64::from(height) {
        return (Vec::new(), 0, 0);
    }
    let x = x.min(width);
    let y = y.min(height);
    let w = w.min(width - x);
    let h = h.min(height - y);
    let mut out = Vec::with_capacity(w as usize * h as usize);
    for row in y..y + h {
        let start = (u64::from(row) * u64::from(width) + u64::from(x)) as usize;
        out.extend_from_slice(&pixels[start..start + w as usize]);
    }
    (out, w, h)
}

/// Decode a `file://` URI (percent-decoding, optional localhost).
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    // Only the empty/localhost authority, no query/fragment:
    // those are not part of a filesystem path and must not be
    // silently folded into a filename.
    if !rest.starts_with('/') || rest.contains(['?', '#']) {
        return None;
    }
    let mut bytes = Vec::with_capacity(rest.len());
    let mut it = rest.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let hi = it.next()?;
            let lo = it.next()?;
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            bytes.push(hex(hi)? << 4 | hex(lo)?);
        } else {
            bytes.push(b);
        }
    }
    if bytes.contains(&0) {
        return None;
    }
    // Percent-encoded traversal (%2e%2e, %2f..) must not
    // decode into a path that escapes where it points.
    if bytes
        .split(|b| *b == b'/')
        .any(|seg| seg == b".." || seg == b".")
    {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

/// Portal request handle path for a unique bus name + token:
/// `/org/freedesktop/portal/request/<sender>/<token>` where the
/// sender has `:` stripped and `.` replaced by `_`.
pub fn portal_handle_path(unique_name: &str, token: &str) -> String {
    // Both segments are interpolated into an object path and
    // an AddMatch rule string: keep only the D-Bus element
    // alphabet so a hostile sender/token cannot inject extra
    // path segments or match-rule fragments.
    let clean = |s: &str| -> String {
        s.chars()
            .take(128)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let sender = clean(unique_name.trim_start_matches(':'));
    let token = clean(token);
    // Empty elements are not valid object-path segments.
    let sender = if sender.is_empty() {
        "_".into()
    } else {
        sender
    };
    let token = if token.is_empty() { "_".into() } else { token };
    format!("/org/freedesktop/portal/request/{sender}/{token}")
}

fn unique_dest(dir: &Path, unix_secs: i64, offset_secs: i64, ext: &str) -> PathBuf {
    let name = crate::screenshot_filename(unix_secs, offset_secs);
    let stem = name.trim_end_matches(".png");
    // Never return an existing path (proof22): the old
    // overflow fallback was returned unchecked and the
    // copy overwrote it. Keep searching suffixes, then
    // pid-qualified overflow names.
    for n in 0..100_000 {
        let p = if n == 0 {
            dir.join(format!("{stem}.{ext}"))
        } else {
            dir.join(format!("{stem}-{n}.{ext}"))
        };
        // symlink_metadata, not exists (proof24): a dangling
        // symlink is occupied; returning it would make the
        // copy follow the link.
        if p.symlink_metadata().is_err() {
            return p;
        }
    }
    for n in 0..100_000 {
        let p = dir.join(format!("{stem}-overflow-{}-{n}.{ext}", std::process::id()));
        if p.symlink_metadata().is_err() {
            return p;
        }
    }
    dir.join(format!(
        "{stem}-overflow-{}-final.{ext}",
        std::process::id()
    ))
}

/// Parse a portal Request `Response` body `(response, results)`:
/// 0 = success with a `uri` result, 1 = user cancelled, anything
/// else = portal failure. Pure, so cancellation/error shapes are
/// unit-tested without a bus. The URI is *not* trusted here;
/// [`validate_portal_image`] gates what gets copied.
#[cfg(unix)]
pub fn parse_portal_response(values: &[platform::dbus::Value]) -> Result<String, String> {
    use platform::dbus::Value;
    let response = match values.first() {
        Some(Value::UInt32(r)) => *r,
        _ => return Err("portal Response missing response code".into()),
    };
    if response == 1 {
        return Err("screenshot cancelled in the portal picker".into());
    }
    if response != 0 {
        return Err(format!("portal screenshot failed (response {response})"));
    }
    // Exact (u, a{sv}) shape; a duplicate "uri" key is
    // ambiguous (which file did the portal mean?) and extra
    // trailing values are not this signal.
    if values.len() != 2 {
        return Err("portal Response body is not (response, results); no uri".into());
    }
    let items = match values.get(1) {
        Some(Value::Array { items, .. }) => items,
        _ => return Err("portal Response carried no uri".to_string()),
    };
    let mut uri: Option<String> = None;
    let mut seen_uri_key = false;
    for item in items {
        if let Value::DictEntry(k, v) = item {
            if matches!(&**k, Value::String(s) if s == "uri") {
                // Duplicate is about the key, not a successfully
                // parsed value: a malformed first uri still
                // claims the key (proof25), so malformed-first +
                // valid-second is still two uri keys.
                if seen_uri_key {
                    return Err("portal Response carried duplicate uri".into());
                }
                seen_uri_key = true;
                if let Value::Variant { value, .. } = &**v {
                    if let Value::String(s) = &**value {
                        uri = Some(s.clone());
                    }
                }
            }
        }
    }
    uri.ok_or_else(|| "portal Response carried no uri".to_string())
}

/// Gate the file a portal hands back before copying it into the
/// screenshot directory: it must be a regular file with an image
/// extension and a plausible size. A buggy/hostile portal must
/// not turn "take a screenshot" into "copy ~/.ssh/id_rsa into
/// Pictures" — extension alone is not proof of content, so the
/// copy also keeps the portal's extension instead of relabelling
/// arbitrary bytes as `.png`.
pub fn validate_portal_image(src: &Path) -> Result<String, String> {
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .ok_or_else(|| format!("portal file {} has no extension", src.display()))?;
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
        return Err(format!(
            "portal returned a non-image file (.{ext}); refusing to copy {}",
            src.display()
        ));
    }
    // symlink_metadata, not metadata: a portal-returned
    // shot.png -> ~/.ssh/id_rsa must refuse, not copy the
    // target into Pictures under an image extension.
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("portal file {} unreadable: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "portal path {} is a symlink; refusing to copy its target",
            src.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "portal path {} is not a regular file",
            src.display()
        ));
    }
    const MAX_PORTAL_BYTES: u64 = 64 * 1024 * 1024;
    if meta.len() == 0 || meta.len() > MAX_PORTAL_BYTES {
        return Err(format!(
            "portal file {} has implausible size {} bytes",
            src.display(),
            meta.len()
        ));
    }
    // Extension is not proof of content: the magic bytes must
    // match the claimed format, so a secret renamed .png (or
    // JPEG bytes mislabelled .png) is refused, not copied
    // into Pictures. Open no-follow where available so a
    // swap after the stat cannot redirect the check.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004;
        opts.custom_flags(FLAGS);
    }
    let mut head = [0u8; 12];
    let read = opts
        .open(src)
        .and_then(|mut f| {
            use std::io::Read;
            let mut n = 0;
            while n < head.len() {
                match f.read(&mut head[n..])? {
                    0 => break,
                    m => n += m,
                }
            }
            Ok(n)
        })
        .map_err(|e| format!("portal file {} unreadable: {e}", src.display()))?;
    let magic_ok = match ext.as_str() {
        "png" => read >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n",
        "jpg" | "jpeg" => read >= 3 && head[..3] == [0xff, 0xd8, 0xff],
        "webp" => read >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP",
        _ => false,
    };
    if !magic_ok {
        return Err(format!(
            "portal file {} content does not match .{ext}; refusing to copy",
            src.display()
        ));
    }
    Ok(ext)
}

// ----- xdg-desktop-portal backend -----

#[cfg(unix)]
fn portal_capture(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    use platform::dbus::{MessageType, Value};
    use platform::dbus_client::{session_bus_addresses, Connection};
    use std::time::{Duration, Instant};

    let addresses = session_bus_addresses().map_err(|e| e.to_string())?;
    let mut conn =
        Connection::connect_any(&addresses).map_err(|e| format!("portal: no session bus ({e})"))?;
    let token = format!("crabby_{}_{}", std::process::id(), unix_secs.unsigned_abs());
    let handle = portal_handle_path(conn.unique_name(), &token);
    // Subscribe before calling so the Response cannot race past us.
    conn.add_match(&format!(
        "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{handle}'"
    ))
    .map_err(|e| format!("portal AddMatch failed: {e}"))?;
    let interactive = mode == CaptureMode::ActiveWindow;
    let options = Value::dict(
        "s",
        "v",
        vec![
            (
                Value::String("handle_token".into()),
                Value::variant(Value::String(token)).map_err(|e| e.to_string())?,
            ),
            (
                Value::String("interactive".into()),
                Value::variant(Value::Bool(interactive)).map_err(|e| e.to_string())?,
            ),
            (
                Value::String("modal".into()),
                Value::variant(Value::Bool(true)).map_err(|e| e.to_string())?,
            ),
        ],
    );
    let reply = conn
        .call_timeout(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Screenshot"),
            "Screenshot",
            &[Value::String(String::new()), options],
            Duration::from_secs(10),
        )
        .map_err(|e| format!("portal Screenshot call failed: {e}"))?;
    let actual_handle = match reply.first() {
        Some(Value::ObjectPath(p)) => p.clone(),
        _ => handle.clone(),
    };
    if actual_handle != handle {
        let _ = conn.add_match(&format!(
            "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='{actual_handle}'"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(if interactive { 180 } else { 30 });
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("portal screenshot timed out waiting for Response".into());
        }
        let msg = conn
            .recv_message(remaining.min(Duration::from_secs(5)))
            .map_err(|e| format!("portal Response wait failed: {e}"))?;
        let Some(msg) = msg else { continue };
        if msg.message_type != MessageType::Signal
            || msg.fields.member.as_deref() != Some("Response")
            || msg.fields.path.as_deref() != Some(actual_handle.as_str())
        {
            continue;
        }
        let values = msg.body_values().map_err(|e| e.to_string())?;
        let uri = parse_portal_response(&values)?;
        let src =
            file_uri_to_path(&uri).ok_or_else(|| format!("portal returned non-file uri {uri}"))?;
        let ext = validate_portal_image(&src)?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let dest = unique_dest(dir, unix_secs, offset_secs, &ext);
        std::fs::copy(&src, &dest)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dest.display()))?;
        let (w, h) = png_dimensions(&dest).unwrap_or((0, 0));
        return Ok(CaptureOutcome {
            path: dest,
            backend: Backend::Portal,
            width: w,
            height: h,
        });
    }
}
#[cfg(not(unix))]
fn portal_capture(
    _mode: CaptureMode,
    _dir: &Path,
    _unix_secs: i64,
    _offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    Err("portal screenshot is Linux/Unix only".into())
}

/// Width/height from a PNG IHDR, if the file is a PNG.
pub fn png_dimensions(path: &Path) -> Option<(u32, u32)> {
    let mut buf = [0u8; 24];
    use std::io::Read;
    std::fs::File::open(path).ok()?.read_exact(&mut buf).ok()?;
    // IHDR chunk length is exactly 13 and dimensions are
    // non-zero (and within PNG's 2^31-1 bound); anything else
    // is not a PNG header, not a 0-sized screenshot.
    if &buf[..8] != b"\x89PNG\r\n\x1a\n"
        || &buf[12..16] != b"IHDR"
        || u32::from_be_bytes(buf[8..12].try_into().ok()?) != 13
    {
        return None;
    }
    let w = u32::from_be_bytes(buf[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(buf[20..24].try_into().ok()?);
    if w == 0 || h == 0 || w > 0x7fff_ffff || h > 0x7fff_ffff {
        return None;
    }
    Some((w, h))
}

// ----- X11 backend (direct libX11 FFI, like platform::x11) -----

#[cfg(target_os = "linux")]
fn x11_capture(
    mode: CaptureMode,
    dir: &Path,
    unix_secs: i64,
    offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
    use std::ptr;

    type Display = c_void;
    type XID = c_ulong;
    #[repr(C)]
    struct XImage {
        width: c_int,
        height: c_int,
        xoffset: c_int,
        format: c_int,
        data: *mut c_char,
        byte_order: c_int, // 0 = LSBFirst
        bitmap_unit: c_int,
        bitmap_bit_order: c_int,
        bitmap_pad: c_int,
        depth: c_int,
        bytes_per_line: c_int,
        bits_per_pixel: c_int,
        red_mask: c_ulong,
        green_mask: c_ulong,
        blue_mask: c_ulong,
        // obdata + f.* function table follow; never touched here,
        // XDestroyImage owns teardown.
    }
    extern "C" {
        fn XOpenDisplay(name: *const c_char) -> *mut Display;
        fn XCloseDisplay(dpy: *mut Display) -> c_int;
        fn XDefaultScreen(dpy: *mut Display) -> c_int;
        fn XRootWindow(dpy: *mut Display, screen: c_int) -> XID;
        fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> XID;
        fn XGetWindowProperty(
            dpy: *mut Display,
            w: XID,
            property: XID,
            offset: i64,
            length: i64,
            delete: c_int,
            req_type: XID,
            actual_type: *mut XID,
            actual_format: *mut c_int,
            nitems: *mut c_ulong,
            bytes_after: *mut c_ulong,
            prop: *mut *mut u8,
        ) -> c_int;
        fn XGetGeometry(
            dpy: *mut Display,
            drawable: XID,
            root: *mut XID,
            x: *mut c_int,
            y: *mut c_int,
            width: *mut u32,
            height: *mut u32,
            border: *mut u32,
            depth: *mut u32,
        ) -> c_int;
        fn XGetImage(
            dpy: *mut Display,
            drawable: XID,
            x: c_int,
            y: c_int,
            width: u32,
            height: u32,
            plane_mask: c_ulong,
            format: c_int,
        ) -> *mut XImage;
        fn XDestroyImage(image: *mut XImage) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
        fn XSync(dpy: *mut Display, discard: c_int) -> c_int;
    }
    const Z_PIXMAP: c_int = 2;
    const ANY_PROPERTY_TYPE: XID = 0;

    unsafe {
        let dpy = XOpenDisplay(ptr::null());
        if dpy.is_null() {
            return Err("XOpenDisplay failed (DISPLAY unset or unreachable)".into());
        }
        let result = (|| -> Result<CaptureOutcome, String> {
            let screen = XDefaultScreen(dpy);
            let root = XRootWindow(dpy, screen);
            let target = match mode {
                CaptureMode::FullScreen => root,
                CaptureMode::ActiveWindow => {
                    let name = CString::new("_NET_ACTIVE_WINDOW").unwrap();
                    let atom = XInternAtom(dpy, name.as_ptr(), 1);
                    if atom == 0 {
                        return Err("no _NET_ACTIVE_WINDOW (no EWMH window manager)".into());
                    }
                    let (mut actual_type, mut actual_format) = (0 as XID, 0 as c_int);
                    let (mut nitems, mut bytes_after) = (0 as c_ulong, 0 as c_ulong);
                    let mut prop: *mut u8 = ptr::null_mut();
                    let status = XGetWindowProperty(
                        dpy,
                        root,
                        atom,
                        0,
                        1,
                        0,
                        ANY_PROPERTY_TYPE,
                        &mut actual_type,
                        &mut actual_format,
                        &mut nitems,
                        &mut bytes_after,
                        &mut prop,
                    );
                    if status != 0 || prop.is_null() || nitems < 1 {
                        if !prop.is_null() {
                            XFree(prop as *mut c_void);
                        }
                        return Err("no active window reported by the window manager".into());
                    }
                    // Format-32 properties come back as longs.
                    let win = *(prop as *const c_ulong) as XID;
                    XFree(prop as *mut c_void);
                    if win == 0 || win == root {
                        return Err("active window is the desktop itself".into());
                    }
                    win
                }
            };
            let (mut groot, mut gx, mut gy) = (0 as XID, 0 as c_int, 0 as c_int);
            let (mut gw, mut gh, mut border, mut depth) = (0u32, 0u32, 0u32, 0u32);
            if XGetGeometry(
                dpy,
                target,
                &mut groot,
                &mut gx,
                &mut gy,
                &mut gw,
                &mut gh,
                &mut border,
                &mut depth,
            ) == 0
                || gw == 0
                || gh == 0
            {
                return Err("XGetGeometry failed for capture target".into());
            }
            // Cap absurd geometry (broken WM / hostile server).
            if gw > 16384 || gh > 16384 {
                return Err(format!("capture geometry {gw}x{gh} is implausible"));
            }
            XSync(dpy, 0);
            let image = XGetImage(dpy, target, 0, 0, gw, gh, c_ulong::MAX, Z_PIXMAP);
            if image.is_null() {
                return Err("XGetImage failed (window gone or not viewable?)".into());
            }
            let img = &*image;
            let (w, h) = (img.width.max(0) as u32, img.height.max(0) as u32);
            let data_len = (img.bytes_per_line.max(0) as usize) * (h as usize);
            let data = std::slice::from_raw_parts(img.data as *const u8, data_len);
            let pixels = convert_pixels(
                data,
                w,
                h,
                img.bytes_per_line.max(0) as usize,
                img.bits_per_pixel.max(0) as u32,
                (
                    img.red_mask as u32,
                    img.green_mask as u32,
                    img.blue_mask as u32,
                ),
                img.byte_order == 0,
            );
            XDestroyImage(image);
            let path = crate::save_screenshot_png(dir, w, h, &pixels, unix_secs, offset_secs)
                .map_err(|e| format!("save screenshot: {e}"))?;
            Ok(CaptureOutcome {
                path,
                backend: Backend::X11,
                width: w,
                height: h,
            })
        })();
        XCloseDisplay(dpy);
        result
    }
}
#[cfg(not(target_os = "linux"))]
fn x11_capture(
    _mode: CaptureMode,
    _dir: &Path,
    _unix_secs: i64,
    _offset_secs: i64,
) -> Result<CaptureOutcome, String> {
    Err("X11 screenshot is Linux only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection() {
        assert_eq!(
            select_backend(None, Some("wayland-1"), Some(":0")).unwrap(),
            Backend::Portal
        );
        assert_eq!(
            select_backend(None, None, Some(":0")).unwrap(),
            Backend::X11
        );
        assert_eq!(
            select_backend(Some("x11"), Some("w"), None).unwrap(),
            Backend::X11
        );
        assert!(select_backend(None, None, None).is_err());
        assert!(select_backend(Some("grim"), None, Some(":0")).is_err());
    }

    #[test]
    fn pixel_conversion_masks_and_crop() {
        // 2x1, 32bpp BGRA byte order in memory (little-endian
        // 0x00RRGGBB with r=0xff0000 g=0xff00 b=0xff).
        let data: Vec<u8> = vec![0x33, 0x22, 0x11, 0x00, 0xff, 0x00, 0x00, 0x00];
        let px = convert_pixels(&data, 2, 1, 8, 32, (0xff0000, 0xff00, 0xff), true);
        assert_eq!(px, vec![0xff11_2233, 0xff00_00ff]);
        // 16bpp RGB565.
        let v: u16 = (31 << 11) | (63 << 5) | 31;
        let px = convert_pixels(
            &v.to_le_bytes(),
            1,
            1,
            2,
            16,
            (0xf800, 0x07e0, 0x001f),
            true,
        );
        assert_eq!(px, vec![0xffff_ffff]);
        let (c, w, h) = crop_pixels(&[1, 2, 3, 4, 5, 6], 3, 2, 1, 0, 99, 1);
        assert_eq!((c, w, h), (vec![2, 3], 2, 1));
    }

    #[test]
    fn uri_and_handle_path() {
        assert_eq!(
            file_uri_to_path("file:///tmp/my%20shot.png").unwrap(),
            PathBuf::from("/tmp/my shot.png")
        );
        assert_eq!(
            file_uri_to_path("file://localhost/tmp/a.png").unwrap(),
            PathBuf::from("/tmp/a.png")
        );
        assert!(file_uri_to_path("https://example.com/a.png").is_none());
        assert_eq!(
            portal_handle_path(":1.42", "crabby_1"),
            "/org/freedesktop/portal/request/1_42/crabby_1"
        );
    }

    #[cfg(unix)]
    #[test]
    fn portal_response_shapes() {
        use platform::dbus::Value as V;
        let ok = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![(
                    V::String("uri".into()),
                    V::variant(V::String("file:///tmp/a.png".into())).unwrap(),
                )],
            ),
        ];
        assert_eq!(parse_portal_response(&ok).unwrap(), "file:///tmp/a.png");
        assert!(parse_portal_response(&[V::UInt32(1)])
            .unwrap_err()
            .contains("cancelled"));
        assert!(parse_portal_response(&[V::UInt32(2)])
            .unwrap_err()
            .contains("response 2"));
        assert!(parse_portal_response(&[V::UInt32(0)])
            .unwrap_err()
            .contains("no uri"));
        assert!(parse_portal_response(&[]).is_err());
    }

    #[test]
    fn portal_image_gate() {
        let dir = std::env::temp_dir().join(format!("crabby-portal-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let png = dir.join("shot.PNG");
        std::fs::write(&png, crate::encode_png(1, 1, &[0xff00_0000])).unwrap();
        assert_eq!(validate_portal_image(&png).unwrap(), "png");
        let key = dir.join("id_rsa");
        std::fs::write(&key, b"secret").unwrap();
        assert!(validate_portal_image(&key)
            .unwrap_err()
            .contains("no extension"));
        let exe = dir.join("evil.png.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        assert!(validate_portal_image(&exe)
            .unwrap_err()
            .contains("non-image"));
        assert!(validate_portal_image(&dir.join("missing.png")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod integration_tests {
    use super::*;
    use platform::dbus::{Message, MessageType, Value as V};
    use platform::dbus_client::{parse_bus_addresses, Connection};
    use std::time::Duration;

    /// Fake xdg-desktop-portal over a real private bus: the client
    /// must subscribe, call Screenshot, await Response, and copy
    /// the returned file URI into the screenshot directory.
    /// Run: cargo test -p crabby-shell -- --ignored --test-threads=1
    #[test]
    #[ignore = "spawns dbus-daemon; run manually"]
    fn portal_screenshot_over_real_bus() {
        let Some((mut bus, addr)) = crate::services::integration_bus_for_tests() else {
            return;
        };
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", &addr);
        std::env::set_var("CRABBY_SCREENSHOT_BACKEND", "portal");
        std::env::set_var("WAYLAND_DISPLAY", "wayland-test");
        let dir = std::env::temp_dir().join(format!("crabby-portal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The "portal" produces this PNG and returns its URI.
        let produced = dir.join("portal-produced.png");
        std::fs::write(&produced, crate::encode_png(4, 3, &[0xff11_2233; 12])).unwrap();
        let produced_uri = format!("file://{}", produced.display());

        let portal_addr = addr.clone();
        let portal = std::thread::spawn(move || {
            let mut conn =
                Connection::connect_any(&parse_bus_addresses(&portal_addr).unwrap()).unwrap();
            assert_eq!(
                conn.request_name("org.freedesktop.portal.Desktop", 4)
                    .unwrap(),
                1
            );
            loop {
                let msg = conn
                    .recv_message(Duration::from_secs(10))
                    .unwrap()
                    .expect("portal call");
                if msg.message_type != MessageType::MethodCall
                    || msg.fields.member.as_deref() != Some("Screenshot")
                {
                    continue;
                }
                let args = msg.body_values().unwrap();
                let token = match &args[1] {
                    V::Array { items, .. } => items.iter().find_map(|item| match item {
                        V::DictEntry(k, v)
                            if matches!(&**k, V::String(s) if s == "handle_token") =>
                        {
                            match &**v {
                                V::Variant { value, .. } => match &**value {
                                    V::String(s) => Some(s.clone()),
                                    _ => None,
                                },
                                _ => None,
                            }
                        }
                        _ => None,
                    }),
                    _ => None,
                }
                .expect("handle_token option");
                let sender = msg.fields.sender.clone().unwrap();
                let handle = portal_handle_path(&sender, &token);
                let reply = Message::method_return(
                    conn.next_serial(),
                    msg.serial,
                    Some(&sender),
                    &[V::ObjectPath(handle.clone())],
                )
                .unwrap();
                conn.send(&reply).unwrap();
                let results = V::dict(
                    "s",
                    "v",
                    vec![(
                        V::String("uri".into()),
                        V::variant(V::String(produced_uri)).unwrap(),
                    )],
                );
                conn.send_signal(
                    &handle,
                    "org.freedesktop.portal.Request",
                    "Response",
                    &[V::UInt32(0), results],
                )
                .unwrap();
                return;
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let out_dir = dir.join("shots");
        let outcome = capture_to_file(CaptureMode::FullScreen, &out_dir, 1_700_000_000, 0)
            .expect("portal capture");
        assert_eq!(outcome.backend, Backend::Portal);
        assert_eq!((outcome.width, outcome.height), (4, 3));
        assert!(outcome.path.exists());
        portal.join().unwrap();
        let _ = bus.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn convert_pixels_hostile_dimensions_never_panic_or_overallocate() {
        // Absurd dimensions with a tiny buffer: no panic, no
        // multi-gigabyte reservation, empty result.
        let out = convert_pixels(
            &[0u8; 16],
            u32::MAX,
            u32::MAX,
            4,
            32,
            (0xff0000, 0xff00, 0xff),
            true,
        );
        assert!(out.is_empty());
        // 64bpp big-endian shifted >= 32 and panicked; an
        // unsupported depth is refused, not converted.
        let out = convert_pixels(&[0xffu8; 64], 2, 2, 16, 64, (0xff0000, 0xff00, 0xff), false);
        assert!(out.is_empty());
        // Stride too small for the width is corrupt, not black pixels.
        let out = convert_pixels(&[0u8; 64], 100, 2, 4, 32, (0xff0000, 0xff00, 0xff), true);
        assert!(out.is_empty());
    }
    #[test]
    fn crop_pixels_short_slice_never_panics() {
        let (out, w, h) = crop_pixels(&[1, 2, 3], 100, 100, 0, 0, 50, 50);
        assert!(out.is_empty() && w == 0 && h == 0);
        let (out, w, h) = crop_pixels(&[1, 2, 3, 4], 2, 2, 1, 1, 1, 1);
        assert_eq!((out, w, h), (vec![4], 1, 1));
    }
}

#[cfg(all(test, unix))]
mod proof6_tests {
    use super::*;

    #[test]
    fn proof6_portal_symlink_to_secret_refused() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof6-portal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("id_rsa");
        std::fs::write(&secret, b"secret").unwrap();
        let shot = dir.join("shot.png");
        std::os::unix::fs::symlink(&secret, &shot).unwrap();
        assert!(
            validate_portal_image(&shot).is_err(),
            "symlink copied as screenshot"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_portal_image_content_must_match_extension() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-capture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A secret renamed .png is not a screenshot.
        let fake = dir.join("shot.png");
        std::fs::write(&fake, b"-----BEGIN OPENSSH PRIVATE KEY-----").unwrap();
        assert!(validate_portal_image(&fake).is_err());
        // JPEG bytes under a .png name are mislabelled.
        let mis = dir.join("shot2.png");
        std::fs::write(&mis, [0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(validate_portal_image(&mis).is_err());
        let real = dir.join("shot3.png");
        std::fs::write(&real, crate::encode_png(2, 2, &[0xff00_0000; 4])).unwrap();
        assert_eq!(validate_portal_image(&real).unwrap(), "png");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof9_handle_path_and_file_uri_refuse_injection() {
        // Sender/token must not inject path segments or
        // AddMatch rule fragments.
        let h = portal_handle_path(":1.42',member='Pwned", "tok/../evil");
        assert!(!h.contains('\''), "{h}");
        assert!(!h.contains(".."), "{h}");
        assert_eq!(
            h.matches('/').count(),
            6,
            "extra path segments injected: {h}"
        );
        assert!(file_uri_to_path("file:///tmp/a%00.png").is_none());
        assert!(file_uri_to_path("file:///tmp/a.png?query").is_none());
        assert!(file_uri_to_path("file:///tmp/a.png#frag").is_none());
        assert!(file_uri_to_path("file://evilhost/tmp/a.png").is_none());
    }
    #[cfg(unix)]
    #[test]
    fn proof9_portal_response_duplicate_uri_is_ambiguous() {
        use platform::dbus::Value as V;
        let dup = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/good.png".into())).unwrap(),
                    ),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&dup).is_err());
        // Extra trailing body values are not the (u, a{sv}) shape.
        let mut extra = dup[..1].to_vec();
        extra.push(V::dict(
            "s",
            "v",
            vec![(
                V::String("uri".into()),
                V::variant(V::String("file:///tmp/a.png".into())).unwrap(),
            )],
        ));
        extra.push(V::String("trailing".into()));
        assert!(parse_portal_response(&extra).is_err());
        // Duplicate detection must not depend on the first
        // uri being a valid string: malformed-first plus
        // valid-second is still two uri keys.
        let malformed_first = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (V::String("uri".into()), V::variant(V::UInt32(7)).unwrap()),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&malformed_first).is_err());
    }
    #[test]
    fn proof9_png_dimensions_refuses_zero_and_bad_ihdr() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-pngdim-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = crate::encode_png(2, 2, &[0xff00_0000; 4]);
        bytes[16..20].copy_from_slice(&0u32.to_be_bytes());
        let p = dir.join("zero.png");
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(png_dimensions(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof9_file_uri_encoded_traversal_and_empty_handle() {
        assert!(file_uri_to_path("file:///tmp/%2e%2e/etc/passwd.png").is_none());
        assert!(file_uri_to_path("file:///tmp/%2f..%2fetc.png").is_none());
        assert!(file_uri_to_path("file:///tmp/ok.png").is_some());
        let h = portal_handle_path("", "");
        assert!(!h.ends_with("//") && !h.contains("//"), "{h}");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_unique_dest_never_returns_existing_after_exhaustion() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof22-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let name = crate::screenshot_filename(0, 0);
        let stem = name.trim_end_matches(".png").to_string();
        for n in 0..1000 {
            let f = if n == 0 {
                format!("{stem}.png")
            } else {
                format!("{stem}-{n}.png")
            };
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(dir.join(format!("{stem}-overflow.png")), b"sentinel").unwrap();
        let dest = unique_dest(&dir, 0, 0, "png");
        assert!(!dest.exists(), "returned existing {dest:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_unique_dest_skips_dangling_symlink() {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof24-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let name = crate::screenshot_filename(0, 0);
        let stem = name.trim_end_matches(".png").to_string();
        let planted = dir.join(format!("{stem}.png"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("sentinel-target"), &planted).unwrap();
        let dest = unique_dest(&dir, 0, 0, "png");
        let _ = std::fs::remove_dir_all(&dir);
        assert_ne!(
            dest, planted,
            "dangling symlink returned as screenshot dest"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof25_portal_malformed_first_uri_still_duplicate() {
        use platform::dbus::Value as V;
        let body = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![
                    (V::String("uri".into()), V::variant(V::UInt32(0)).unwrap()),
                    (
                        V::String("uri".into()),
                        V::variant(V::String("file:///tmp/evil.png".into())).unwrap(),
                    ),
                ],
            ),
        ];
        assert!(parse_portal_response(&body).is_err());
        // A single malformed uri is also refused, never rescued.
        let single = vec![
            V::UInt32(0),
            V::dict(
                "s",
                "v",
                vec![(V::String("uri".into()), V::variant(V::UInt32(0)).unwrap())],
            ),
        ];
        assert!(parse_portal_response(&single).is_err());
    }
}
