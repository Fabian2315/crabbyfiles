//! Windows shell COM handlers, shipped as `crabby_shell.dll`.
//!
//! Explorer thumbnail providers and preview handlers are in-proc
//! COM servers: they must live in a DLL beside the exe, not in
//! the main executable. The `crabby-shell-dll` cdylib crate
//! (`crates/shell-dll`) re-exports `DllGetClassObject` /
//! `DllCanUnloadNow` / `DllRegisterServer` /
//! `DllUnregisterServer` from here and registers the image
//! decoder (from the `render` crate) that `GetThumbnail` uses,
//! so this crate keeps its no-dependencies layering: `platform`
//! knows COM + `HBITMAP`, the DLL crate knows image decoding.
//!
//! Status: the thumbnail provider is implemented (read the
//! `IStream`, decode, scale to fit, `CreateDIBSection` 32bpp
//! top-down premultiplied BGRA, `WTSAT_ARGB`), and so is the
//! preview handler: `IPreviewHandler` + `IInitializeWithStream`
//! + `IInitializeWithFile` + `IObjectWithSite` + `IOleWindow` +
//! `IPreviewHandlerVisuals`, decoding with the same injected
//! decoder and painting into a child window of Explorer's
//! preview pane (`StretchDIBits`, aspect-fitted, composited
//! over the host background color). Everything here is
//! type-checked for `x86_64-pc-windows-gnu` and the pure parts
//! (vtables, refcounting, stream reading, pixel conversion,
//! fit math, the handler state machine) are unit-tested on any
//! OS, but this code has **never run on real Windows**; the
//! IIDs below should still be verified against the Windows SDK
//! headers (`thumbcache.h`, `shobjidl_core.h`) on a Windows box.
//!
//! Registration (CLSID keys, `SystemFileAssociations` ShellEx
//! entries, PreviewHandlers list) is the per-user plan in
//! [`super::shell::windows_registry_plan`], written either by
//! the app (Settings → System / `--register-shell`) or by
//! `DllRegisterServer` (`regsvr32 crabby_shell.dll`, still
//! per-user `HKCU`, no admin needed). Explorer ignores the
//! registration while the DLL is missing beside the exe, and
//! the Settings toggle is disabled in that case.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

pub type HResult = i32;
pub const S_OK: HResult = 0;
pub const S_FALSE: HResult = 1;
pub const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
pub const E_NOTIMPL: HResult = 0x8000_4001u32 as i32;
pub const E_POINTER: HResult = 0x8000_4003u32 as i32;
pub const E_FAIL: HResult = 0x8000_4005u32 as i32;
pub const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;
pub const CLASS_E_CLASSNOTAVAILABLE: HResult = 0x8004_0111u32 as i32;

/// Decoded thumbnail pixels handed from the DLL crate's decoder
/// to `GetThumbnail`: straight-alpha ARGB8888 (`0xAARRGGBB`),
/// row-major, already scaled to fit within `cx` x `cx`.
pub struct ThumbnailPixels {
    pub width: u32,
    pub height: u32,
    pub argb: Vec<u32>,
}

/// Image decoder injected by the `crabby-shell-dll` crate
/// (backed by `render::image::decode_image` + `Image::thumbnail`).
/// `cx` is the requested maximum thumbnail dimension in pixels.
/// Returns `None` for undecodable input, which `GetThumbnail`
/// reports as `E_FAIL` so Explorer falls back to its own handler.
pub type ThumbnailDecoder = fn(&[u8], u32) -> Option<ThumbnailPixels>;

static THUMBNAIL_DECODER: OnceLock<ThumbnailDecoder> = OnceLock::new();

/// Register the thumbnail decoder. Called by the DLL crate from
/// its `DllGetClassObject` / `DllRegisterServer` entry points,
/// before Explorer can create a provider. First call wins;
/// later calls are no-ops. Without a decoder, `GetThumbnail`
/// returns `E_NOTIMPL` (e.g. if this module is ever linked
/// into the exe without the DLL crate).
pub fn set_thumbnail_decoder(decoder: ThumbnailDecoder) {
    let _ = THUMBNAIL_DECODER.set(decoder);
}

/// Straight-alpha ARGB8888 -> premultiplied BGRA bytes, the
/// memory layout of a 32bpp `CreateDIBSection` bitmap reported
/// as `WTSAT_ARGB`.
pub fn premultiplied_bgra(argb: u32) -> [u8; 4] {
    let a = (argb >> 24) & 0xff;
    let premul = |c: u32| ((c * a + 127) / 255) as u8;
    [
        premul(argb & 0xff),
        premul((argb >> 8) & 0xff),
        premul((argb >> 16) & 0xff),
        a as u8,
    ]
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        Self {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: d4,
        }
    }

    /// Canonical `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` form,
    /// matching the registry-plan CLSID strings in `shell`.
    pub fn to_canonical(self) -> String {
        let d = self.data4;
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }

    /// Parse the canonical form (braces optional, any case).
    /// Anything else is `None`, never a partially-parsed GUID.
    pub fn parse(text: &str) -> Option<Self> {
        // Braces are a matched pair or absent; a lone brace is
        // not repaired into the canonical form.
        let text = match (text.strip_prefix('{'), text.strip_suffix('}')) {
            (Some(_), Some(_)) => &text[1..text.len() - 1],
            (None, None) => text,
            _ => return None,
        };
        let mut parts = text.split('-');
        let hex = |s: &str, len: usize| -> Option<u64> {
            if s.len() != len || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(s, 16).ok()
        };
        let data1 = hex(parts.next()?, 8)? as u32;
        let data2 = hex(parts.next()?, 4)? as u16;
        let data3 = hex(parts.next()?, 4)? as u16;
        let g4 = hex(parts.next()?, 4)?;
        let g5 = hex(parts.next()?, 12)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self::new(
            data1,
            data2,
            data3,
            [
                (g4 >> 8) as u8,
                g4 as u8,
                (g5 >> 40) as u8,
                (g5 >> 32) as u8,
                (g5 >> 24) as u8,
                (g5 >> 16) as u8,
                (g5 >> 8) as u8,
                g5 as u8,
            ],
        ))
    }
}

/// IID_IUnknown.
pub const IID_IUNKNOWN: Guid = Guid::new(
    0x0000_0000,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
/// IID_IClassFactory.
pub const IID_ICLASS_FACTORY: Guid = Guid::new(
    0x0000_0001,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
/// IID_IThumbnailProvider (thumbcache.h) — verify against SDK.
pub const IID_ITHUMBNAIL_PROVIDER: Guid = Guid::new(
    0xE357_FCCD,
    0xA995,
    0x4576,
    [0xB0, 0x1F, 0x23, 0x46, 0x30, 0x15, 0x4E, 0x2C],
);
/// IID_IInitializeWithStream (shobjidl_core.h) — verify vs SDK.
pub const IID_IINITIALIZE_WITH_STREAM: Guid = Guid::new(
    0xB824_B49D,
    0x22AC,
    0x4161,
    [0xAC, 0x8A, 0x99, 0x16, 0xE8, 0xFA, 0x3F, 0x7F],
);
/// IID_IPreviewHandler (shobjidl_core.h) — verify against SDK.
pub const IID_IPREVIEW_HANDLER: Guid = Guid::new(
    0x8895_B1C6,
    0xB41F,
    0x4C1C,
    [0xA5, 0x62, 0x0D, 0x56, 0x42, 0x50, 0x83, 0x6F],
);
/// CLSID of our thumbnail provider (must match
/// `shell::THUMBNAIL_CLSID`).
pub const CLSID_THUMBNAIL: Guid = Guid::new(
    0x7E3A_9C41,
    0x5B2D,
    0x4F08,
    [0xA6, 0xE1, 0x9D, 0x2C, 0x4B, 0x8F, 0x10, 0x57],
);
/// CLSID of our preview handler (must match `shell::PREVIEW_CLSID`).
pub const CLSID_PREVIEW: Guid = Guid::new(
    0x7E3A_9C42,
    0x5B2D,
    0x4F08,
    [0xA6, 0xE1, 0x9D, 0x2C, 0x4B, 0x8F, 0x10, 0x57],
);
/// IID_IOleWindow (oleidl.h).
pub const IID_IOLE_WINDOW: Guid = Guid::new(
    0x0000_0114,
    0x0000,
    0x0000,
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
);
/// IID_IObjectWithSite (ocidl.h).
pub const IID_IOBJECT_WITH_SITE: Guid = Guid::new(
    0xFC48_01A3,
    0x2BA9,
    0x11CF,
    [0xA2, 0x29, 0x00, 0xAA, 0x00, 0x3D, 0x73, 0x52],
);
/// IID_IInitializeWithFile (shobjidl_core.h).
pub const IID_IINITIALIZE_WITH_FILE: Guid = Guid::new(
    0xB7D1_4566,
    0x0509,
    0x4CCE,
    [0xA7, 0x1F, 0x0A, 0x55, 0x42, 0x33, 0xBD, 0x9B],
);
/// IID_IPreviewHandlerVisuals (shobjidl_core.h).
pub const IID_IPREVIEW_HANDLER_VISUALS: Guid = Guid::new(
    0x196B_F9A5,
    0xB346,
    0x4EF0,
    [0xAA, 0x1E, 0x5D, 0xCD, 0xB7, 0x67, 0x68, 0xB1],
);

/// Win32 `RECT` as handed to `IPreviewHandler::SetWindow` /
/// `SetRect` (coordinates relative to the parent window).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PreviewRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl PreviewRect {
    pub fn width(&self) -> i32 {
        // Saturating: a hostile RECT (left=i32::MIN, right=i32::MAX)
        // overflowed plain subtraction.
        self.right.saturating_sub(self.left)
    }
    pub fn height(&self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }
    /// Rect with left<=right, top<=bottom (inverted rects from a
    /// host are normalized rather than producing negative sizes).
    pub fn normalized(self) -> Self {
        Self {
            left: self.left.min(self.right),
            right: self.left.max(self.right),
            top: self.top.min(self.bottom),
            bottom: self.top.max(self.bottom),
        }
    }
}

impl ThumbnailPixels {
    /// Validate decoder output before it reaches GDI: non-zero,
    /// within the requested bound, and exactly w*h pixels
    /// (checked multiplication).
    pub fn validate(&self, cx: u32) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= cx.max(1)
            && self.height <= cx.max(1)
            && (self.width as usize)
                .checked_mul(self.height as usize)
                .is_some_and(|n| n == self.argb.len())
    }
}

/// Largest centered rect with the image's aspect ratio that fits
/// `container_w` x `container_h` (origin at 0,0). Upscaling is
/// allowed: Explorer's preview pane expects the image to fill
/// the pane, unlike thumbnails which never upscale. Pure; the
/// paint path stretches the decoded pixels into this rect.
pub fn fit_rect(container_w: i32, container_h: i32, image_w: u32, image_h: u32) -> PreviewRect {
    if container_w <= 0 || container_h <= 0 || image_w == 0 || image_h == 0 {
        return PreviewRect::default();
    }
    let (cw, ch) = (container_w as u64, container_h as u64);
    let (iw, ih) = (image_w as u64, image_h as u64);
    // Cross-multiply instead of floats: width-limited when
    // cw/iw <= ch/ih, i.e. cw*ih <= ch*iw.
    let (dw, dh) = if cw * ih <= ch * iw {
        (cw, (ih * cw / iw).max(1).min(ch))
    } else {
        ((iw * ch / ih).max(1).min(cw), ch)
    };
    let left = (container_w - dw as i32) / 2;
    let top = (container_h - dh as i32) / 2;
    PreviewRect {
        left,
        top,
        right: left + dw as i32,
        bottom: top + dh as i32,
    }
}

/// Decode size for a preview in `rect`: the decoder scales to
/// fit `cx` x `cx` without upscaling, so ask for the pane's
/// larger dimension, clamped so a huge pane cannot force an
/// unbounded decode in Explorer's process and a tiny/unknown
/// pane still gets a usable image.
pub fn preview_decode_dimension(rect: PreviewRect) -> u32 {
    let largest = rect.width().max(rect.height());
    if largest <= 0 {
        1024
    } else {
        (largest as u32).clamp(512, 4096)
    }
}

/// Straight-alpha ARGB8888 composited over an opaque Win32
/// `COLORREF` (`0x00BBGGRR`) background, as BGRA bytes for a
/// 32bpp DIB. The preview window paints with `StretchDIBits`,
/// which ignores alpha, so transparency must be resolved
/// against the handler background color up front.
pub fn composite_over_bg(argb: u32, colorref: u32) -> [u8; 4] {
    let a = (argb >> 24) & 0xff;
    let blend = |fg: u32, bg: u32| ((fg * a + bg * (255 - a) + 127) / 255) as u8;
    [
        blend(argb & 0xff, (colorref >> 16) & 0xff),
        blend((argb >> 8) & 0xff, (colorref >> 8) & 0xff),
        blend((argb >> 16) & 0xff, colorref & 0xff),
        0xff,
    ]
}

/// WTS_ALPHATYPE values for `GetThumbnail`.
pub const WTSAT_UNKNOWN: u32 = 0;
pub const WTSAT_RGB: u32 = 1;
pub const WTSAT_ARGB: u32 = 2;

type QueryInterfaceFn =
    unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult;
type AddRefFn = unsafe extern "system" fn(*mut c_void) -> u32;
type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;

#[repr(C)]
pub struct IUnknownVtbl {
    pub query_interface: QueryInterfaceFn,
    pub add_ref: AddRefFn,
    pub release: ReleaseFn,
}

/// IThumbnailProvider vtable: IUnknown + GetThumbnail.
/// `phbmp` receives an HBITMAP the caller owns; `pdw_alpha`
/// receives a WTS_ALPHATYPE.
#[repr(C)]
pub struct IThumbnailProviderVtbl {
    pub base: IUnknownVtbl,
    pub get_thumbnail: unsafe extern "system" fn(*mut c_void, u32, *mut isize, *mut u32) -> HResult,
}

/// IInitializeWithStream vtable: IUnknown + Initialize.
/// Explorer hands the provider an IStream over the file so
/// handlers never need the path (works for cloud placeholders).
#[repr(C)]
pub struct IInitializeWithStreamVtbl {
    pub base: IUnknownVtbl,
    pub initialize: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> HResult,
}

/// IStream vtable (objidl.h): IUnknown + ISequentialStream
/// (Read/Write) + Seek/SetSize/CopyTo/Commit/Revert/LockRegion/
/// UnlockRegion/Stat/Clone. We only call Read and Seek; the
/// rest are declared so the layout is exact and test fakes can
/// implement the whole table.
#[repr(C)]
pub struct IStreamVtbl {
    pub base: IUnknownVtbl,
    pub read: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> HResult,
    pub write: unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32) -> HResult,
    pub seek: unsafe extern "system" fn(*mut c_void, i64, u32, *mut u64) -> HResult,
    pub set_size: unsafe extern "system" fn(*mut c_void, u64) -> HResult,
    pub copy_to:
        unsafe extern "system" fn(*mut c_void, *mut c_void, u64, *mut u64, *mut u64) -> HResult,
    pub commit: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
    pub revert: unsafe extern "system" fn(*mut c_void) -> HResult,
    pub lock_region: unsafe extern "system" fn(*mut c_void, u64, u64, u32) -> HResult,
    pub unlock_region: unsafe extern "system" fn(*mut c_void, u64, u64, u32) -> HResult,
    pub stat: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> HResult,
    pub clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult,
}

/// Largest stream we will buffer for a thumbnail. Explorer runs
/// providers in-proc, so an unbounded read of a hostile or huge
/// file would bloat (or OOM) Explorer itself; 32 MiB covers any
/// plausible photo while keeping the worst case bounded.
pub const MAX_THUMBNAIL_STREAM_BYTES: usize = 32 * 1024 * 1024;

/// Read an `IStream` to EOF from the start. Best-effort seek to
/// offset 0 first (Explorer normally hands over a fresh stream,
/// but a reused provider may have a moved cursor). Returns
/// `None` on read error or if the stream exceeds
/// [`MAX_THUMBNAIL_STREAM_BYTES`].
///
/// # Safety
/// `stream` must be a valid `IStream` interface pointer.
pub unsafe fn read_stream_all(stream: *mut c_void) -> Option<Vec<u8>> {
    if stream.is_null() {
        return None;
    }
    let vtbl = *(stream as *const *const IStreamVtbl);
    const STREAM_SEEK_SET: u32 = 0;
    // Ignore seek failure: read from wherever the cursor is.
    let _ = ((*vtbl).seek)(stream, 0, STREAM_SEEK_SET, std::ptr::null_mut());
    let mut data = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let mut read: u32 = 0;
        let hr = ((*vtbl).read)(
            stream,
            chunk.as_mut_ptr() as *mut c_void,
            chunk.len() as u32,
            &mut read,
        );
        if hr < 0 {
            return None;
        }
        if read == 0 {
            break; // EOF (S_OK with 0 bytes, or S_FALSE)
        }
        if read as usize > chunk.len() {
            return None; // stream lied about bytes written; buffer is corrupt
        }
        let read = read as usize;
        if data.len() + read > MAX_THUMBNAIL_STREAM_BYTES {
            return None;
        }
        data.extend_from_slice(&chunk[..read]);
        if hr == S_FALSE {
            break;
        }
    }
    Some(data)
}

/// IClassFactory vtable.
#[repr(C)]
pub struct IClassFactoryVtbl {
    pub base: IUnknownVtbl,
    pub create_instance: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult,
    pub lock_server: unsafe extern "system" fn(*mut c_void, i32) -> HResult,
}

/// The provider object. Two interface pointers (thumbnail +
/// initialize-with-stream) share one refcount, the standard
/// multi-interface COM layout: each interface pointer points at
/// its own vtable slot inside the object, and methods recover
/// the object via offset.
#[repr(C)]
pub struct ThumbnailProvider {
    thumbnail_vtbl: *const IThumbnailProviderVtbl,
    stream_vtbl: *const IInitializeWithStreamVtbl,
    refs: AtomicU32,
    /// IStream handed to Initialize (owned reference), if any.
    stream: *mut c_void,
}

// SAFETY: Explorer may call from a thread pool; the refcount is
// atomic and the stream pointer is only touched under the
// apartment model we register (ThreadingModel=Apartment).
unsafe impl Send for ThumbnailProvider {}
unsafe impl Sync for ThumbnailProvider {}

static OBJECT_COUNT: AtomicU32 = AtomicU32::new(0);
static LOCK_COUNT: AtomicU32 = AtomicU32::new(0);

unsafe fn provider_from_thumbnail(this: *mut c_void) -> *mut ThumbnailProvider {
    this as *mut ThumbnailProvider
}
unsafe fn provider_from_stream(this: *mut c_void) -> *mut ThumbnailProvider {
    // stream_vtbl is the second field.
    (this as *mut u8).sub(std::mem::size_of::<usize>()) as *mut ThumbnailProvider
}

unsafe extern "system" fn provider_qi(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    let provider = provider_from_thumbnail(this);
    let iid = &*iid;
    let iface = if *iid == IID_IUNKNOWN || *iid == IID_ITHUMBNAIL_PROVIDER {
        provider as *mut c_void
    } else if *iid == IID_IINITIALIZE_WITH_STREAM {
        // Address of the second vtable slot.
        (&mut (*provider).stream_vtbl) as *mut _ as *mut c_void
    } else {
        *out = std::ptr::null_mut();
        return E_NOINTERFACE;
    };
    *out = iface;
    provider_add_ref(provider as *mut c_void);
    S_OK
}

unsafe extern "system" fn provider_qi_stream(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    provider_qi(provider_from_stream(this) as *mut c_void, iid, out)
}

unsafe extern "system" fn provider_add_ref(this: *mut c_void) -> u32 {
    let provider = provider_from_thumbnail(this);
    (*provider)
        .refs
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |r| {
            Some(r.saturating_add(1))
        })
        .unwrap_or(u32::MAX)
        .saturating_add(1)
}
unsafe extern "system" fn provider_add_ref_stream(this: *mut c_void) -> u32 {
    provider_add_ref(provider_from_stream(this) as *mut c_void)
}

unsafe extern "system" fn provider_release(this: *mut c_void) -> u32 {
    let provider = provider_from_thumbnail(this);
    let refs = (*provider).refs.fetch_sub(1, Ordering::SeqCst) - 1;
    if refs == 0 {
        // Release the stored stream, then free the object.
        let stream = (*provider).stream;
        if !stream.is_null() {
            let vtbl = *(stream as *const *const IUnknownVtbl);
            ((*vtbl).release)(stream);
        }
        drop(Box::from_raw(provider));
        OBJECT_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
    refs
}
unsafe extern "system" fn provider_release_stream(this: *mut c_void) -> u32 {
    provider_release(provider_from_stream(this) as *mut c_void)
}

/// `IThumbnailProvider::GetThumbnail`: read the stream handed
/// to `Initialize`, decode + scale via the injected decoder,
/// and hand Explorer a caller-owned 32bpp top-down DIB section
/// (`WTSAT_ARGB`, premultiplied BGRA). Any failure is `E_FAIL`
/// (or `E_NOTIMPL` when no decoder is registered) so Explorer
/// falls back to its built-in handler instead of showing a
/// broken thumbnail.
unsafe extern "system" fn provider_get_thumbnail(
    this: *mut c_void,
    cx: u32,
    phbmp: *mut isize,
    pdw_alpha: *mut u32,
) -> HResult {
    if phbmp.is_null() || pdw_alpha.is_null() {
        return E_POINTER;
    }
    *phbmp = 0;
    *pdw_alpha = WTSAT_UNKNOWN;
    if cx == 0 {
        return E_INVALIDARG;
    }
    let Some(decoder) = THUMBNAIL_DECODER.get() else {
        return E_NOTIMPL;
    };
    let provider = provider_from_thumbnail(this);
    let stream = (*provider).stream;
    if stream.is_null() {
        return E_FAIL; // Initialize was never called
    }
    let Some(data) = read_stream_all(stream) else {
        return E_FAIL;
    };
    // The decoder runs in Explorer's process; never let a panic
    // cross the COM boundary. (Release builds use panic=abort,
    // where this cannot catch — the decoders are Result-based
    // and the stream is size-capped above; see
    // docs/SHELL_INTEGRATION.md.)
    let decoded = std::panic::catch_unwind(|| decoder(&data, cx));
    let pixels = match decoded {
        Ok(Some(pixels)) => pixels,
        _ => return E_FAIL,
    };
    if !pixels.validate(cx) {
        return E_FAIL;
    }
    #[cfg(windows)]
    {
        match create_dib_thumbnail(&pixels) {
            Some(hbmp) => {
                *phbmp = hbmp;
                *pdw_alpha = WTSAT_ARGB;
                S_OK
            }
            None => E_FAIL,
        }
    }
    #[cfg(not(windows))]
    {
        // No HBITMAP off Windows; the decode path above still
        // runs so unit tests can exercise it with a fake stream.
        let _ = pixels;
        E_NOTIMPL
    }
}

/// Build the `HBITMAP` for `GetThumbnail`: 32bpp top-down
/// `CreateDIBSection`, pixels copied as premultiplied BGRA.
/// Caller owns the bitmap (`DeleteObject` when done).
#[cfg(windows)]
fn create_dib_thumbnail(pixels: &ThumbnailPixels) -> Option<isize> {
    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_pels_per_meter: i32,
        y_pels_per_meter: i32,
        clr_used: u32,
        clr_important: u32,
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateDIBSection(
            hdc: isize,
            bmi: *const BitmapInfoHeader,
            usage: u32,
            bits: *mut *mut c_void,
            section: isize,
            offset: u32,
        ) -> isize;
        fn DeleteObject(obj: isize) -> i32;
    }
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    let header = BitmapInfoHeader {
        size: std::mem::size_of::<BitmapInfoHeader>() as u32,
        width: pixels.width as i32,
        // Negative height = top-down rows, matching our pixels.
        height: -(pixels.height as i32),
        planes: 1,
        bit_count: 32,
        compression: BI_RGB,
        size_image: 0,
        x_pels_per_meter: 0,
        y_pels_per_meter: 0,
        clr_used: 0,
        clr_important: 0,
    };
    let mut bits: *mut c_void = std::ptr::null_mut();
    let hbmp = unsafe { CreateDIBSection(0, &header, DIB_RGB_COLORS, &mut bits, 0, 0) };
    if hbmp == 0 || bits.is_null() {
        if hbmp != 0 {
            unsafe { DeleteObject(hbmp) };
        }
        return None;
    }
    // 32bpp rows are already DWORD-aligned; no padding needed.
    let out = bits as *mut u8;
    for (i, &argb) in pixels.argb.iter().enumerate() {
        let bgra = premultiplied_bgra(argb);
        unsafe {
            std::ptr::copy_nonoverlapping(bgra.as_ptr(), out.add(i * 4), 4);
        }
    }
    Some(hbmp)
}

unsafe extern "system" fn provider_initialize(
    this: *mut c_void,
    stream: *mut c_void,
    _mode: u32,
) -> HResult {
    if stream.is_null() {
        return E_POINTER;
    }
    let provider = provider_from_stream(this);
    // Take our own reference; release any previous stream.
    let vtbl = *(stream as *const *const IUnknownVtbl);
    ((*vtbl).add_ref)(stream);
    let old = (*provider).stream;
    if !old.is_null() {
        let old_vtbl = *(old as *const *const IUnknownVtbl);
        ((*old_vtbl).release)(old);
    }
    (*provider).stream = stream;
    S_OK
}

static THUMBNAIL_VTBL: IThumbnailProviderVtbl = IThumbnailProviderVtbl {
    base: IUnknownVtbl {
        query_interface: provider_qi,
        add_ref: provider_add_ref,
        release: provider_release,
    },
    get_thumbnail: provider_get_thumbnail,
};
static STREAM_VTBL: IInitializeWithStreamVtbl = IInitializeWithStreamVtbl {
    base: IUnknownVtbl {
        query_interface: provider_qi_stream,
        add_ref: provider_add_ref_stream,
        release: provider_release_stream,
    },
    initialize: provider_initialize,
};

impl ThumbnailProvider {
    /// Create with refcount 1 (the caller's reference).
    pub fn new() -> *mut ThumbnailProvider {
        OBJECT_COUNT.fetch_add(1, Ordering::SeqCst);
        Box::into_raw(Box::new(ThumbnailProvider {
            thumbnail_vtbl: &THUMBNAIL_VTBL,
            stream_vtbl: &STREAM_VTBL,
            refs: AtomicU32::new(1),
            stream: std::ptr::null_mut(),
        }))
    }
}

// ---------------------------------------------------------------------------
// Preview handler (IPreviewHandler + friends)
// ---------------------------------------------------------------------------

/// IPreviewHandler vtable (shobjidl_core.h): IUnknown +
/// SetWindow/SetRect/DoPreview/Unload/SetFocus/QueryFocus/
/// TranslateAccelerator. `hwnd` values are `isize` (HWND),
/// rects are `*const PreviewRect`, the accelerator message is
/// an opaque `MSG*`.
#[repr(C)]
pub struct IPreviewHandlerVtbl {
    pub base: IUnknownVtbl,
    pub set_window: unsafe extern "system" fn(*mut c_void, isize, *const PreviewRect) -> HResult,
    pub set_rect: unsafe extern "system" fn(*mut c_void, *const PreviewRect) -> HResult,
    pub do_preview: unsafe extern "system" fn(*mut c_void) -> HResult,
    pub unload: unsafe extern "system" fn(*mut c_void) -> HResult,
    pub set_focus: unsafe extern "system" fn(*mut c_void) -> HResult,
    pub query_focus: unsafe extern "system" fn(*mut c_void, *mut isize) -> HResult,
    pub translate_accelerator: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
}

/// IInitializeWithFile vtable: IUnknown + Initialize(path, mode).
#[repr(C)]
pub struct IInitializeWithFileVtbl {
    pub base: IUnknownVtbl,
    pub initialize: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> HResult,
}

/// IObjectWithSite vtable (ocidl.h): IUnknown + SetSite/GetSite.
#[repr(C)]
pub struct IObjectWithSiteVtbl {
    pub base: IUnknownVtbl,
    pub set_site: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
    pub get_site: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
}

/// IOleWindow vtable (oleidl.h): IUnknown + GetWindow/
/// ContextSensitiveHelp.
#[repr(C)]
pub struct IOleWindowVtbl {
    pub base: IUnknownVtbl,
    pub get_window: unsafe extern "system" fn(*mut c_void, *mut isize) -> HResult,
    pub context_sensitive_help: unsafe extern "system" fn(*mut c_void, i32) -> HResult,
}

/// Win32 `LOGFONTW` (wingdi.h), copied by
/// `IPreviewHandlerVisuals::SetFont`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)] // fields are read by CreateFontIndirectW on Windows
pub struct LogFontW {
    pub height: i32,
    pub width: i32,
    pub escapement: i32,
    pub orientation: i32,
    pub weight: i32,
    pub italic: u8,
    pub underline: u8,
    pub strike_out: u8,
    pub char_set: u8,
    pub out_precision: u8,
    pub clip_precision: u8,
    pub quality: u8,
    pub pitch_and_family: u8,
    pub face_name: [u16; 32],
}

/// IPreviewHandlerVisuals vtable: IUnknown +
/// SetBackgroundColor/SetFont/SetTextColor. Colors are Win32
/// `COLORREF` (`0x00BBGGRR`).
#[repr(C)]
pub struct IPreviewHandlerVisualsVtbl {
    pub base: IUnknownVtbl,
    pub set_background_color: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
    pub set_font: unsafe extern "system" fn(*mut c_void, *const LogFontW) -> HResult,
    pub set_text_color: unsafe extern "system" fn(*mut c_void, u32) -> HResult,
}

// Interface slot indices inside PreviewHandler (each slot is one
// vtable pointer at the head of the object, COM multi-interface
// layout, same scheme as ThumbnailProvider).
const SLOT_PREVIEW: usize = 0;
const SLOT_STREAM: usize = 1;
const SLOT_FILE: usize = 2;
const SLOT_SITE: usize = 3;
const SLOT_OLE_WINDOW: usize = 4;
const SLOT_VISUALS: usize = 5;

/// The preview handler object. Explorer (via the preview host)
/// drives it as: `IInitializeWithStream`/`IInitializeWithFile`,
/// `IObjectWithSite::SetSite`, `SetWindow`, `SetRect`,
/// `DoPreview`, then `Unload` when the selection changes. We
/// decode with the same injected decoder as thumbnails (image
/// formats + PDF first page) and paint into a child window of
/// the pane. Undecodable input returns `E_FAIL` from
/// `DoPreview` so Explorer shows its own fallback.
#[repr(C)]
pub struct PreviewHandler {
    preview_vtbl: *const IPreviewHandlerVtbl,
    stream_vtbl: *const IInitializeWithStreamVtbl,
    file_vtbl: *const IInitializeWithFileVtbl,
    site_vtbl: *const IObjectWithSiteVtbl,
    ole_window_vtbl: *const IOleWindowVtbl,
    visuals_vtbl: *const IPreviewHandlerVisualsVtbl,
    refs: AtomicU32,
    /// IStream from IInitializeWithStream (owned reference).
    stream: *mut c_void,
    /// Site from IObjectWithSite (owned reference).
    site: *mut c_void,
    /// Path from IInitializeWithFile, if that path was used.
    file_path: Option<std::path::PathBuf>,
    /// Parent HWND from SetWindow (0 = not set yet).
    parent: isize,
    /// Our child HWND (Windows only; 0 elsewhere / not created).
    child: isize,
    rect: PreviewRect,
    /// Decoded preview pixels (straight-alpha ARGB).
    pixels: Option<ThumbnailPixels>,
    /// `pixels` composited over `bgra_bg`, cached for painting.
    bgra: Vec<u8>,
    bgra_bg: u32,
    /// COLORREF background (IPreviewHandlerVisuals), default white.
    bg_color: u32,
    /// COLORREF text color for the placeholder, default black.
    text_color: u32,
    font: Option<LogFontW>,
    /// DoPreview succeeded; create the child on SetWindow if the
    /// parent arrives after the decode.
    preview_started: bool,
}

// SAFETY: same reasoning as ThumbnailProvider — atomic refcount,
// Apartment threading model, window owned by the creating thread.
unsafe impl Send for PreviewHandler {}
unsafe impl Sync for PreviewHandler {}

unsafe fn preview_from_slot(this: *mut c_void, slot: usize) -> *mut PreviewHandler {
    (this as *mut u8).sub(slot * std::mem::size_of::<usize>()) as *mut PreviewHandler
}

unsafe fn preview_slot_ptr(handler: *mut PreviewHandler, slot: usize) -> *mut c_void {
    (handler as *mut u8).add(slot * std::mem::size_of::<usize>()) as *mut c_void
}

/// Replace an owned COM pointer: AddRef the new one (if any),
/// Release the old one (if any).
unsafe fn replace_com_ptr(slot: &mut *mut c_void, new: *mut c_void) {
    if !new.is_null() {
        let vtbl = *(new as *const *const IUnknownVtbl);
        ((*vtbl).add_ref)(new);
    }
    let old = std::mem::replace(slot, new);
    if !old.is_null() {
        let vtbl = *(old as *const *const IUnknownVtbl);
        ((*vtbl).release)(old);
    }
}

unsafe extern "system" fn preview_qi(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    let iid = &*iid;
    let slot = if *iid == IID_IUNKNOWN || *iid == IID_IPREVIEW_HANDLER {
        SLOT_PREVIEW
    } else if *iid == IID_IINITIALIZE_WITH_STREAM {
        SLOT_STREAM
    } else if *iid == IID_IINITIALIZE_WITH_FILE {
        SLOT_FILE
    } else if *iid == IID_IOBJECT_WITH_SITE {
        SLOT_SITE
    } else if *iid == IID_IOLE_WINDOW {
        SLOT_OLE_WINDOW
    } else if *iid == IID_IPREVIEW_HANDLER_VISUALS {
        SLOT_VISUALS
    } else {
        *out = std::ptr::null_mut();
        return E_NOINTERFACE;
    };
    *out = preview_slot_ptr(handler, slot);
    preview_add_ref(handler as *mut c_void);
    S_OK
}

unsafe extern "system" fn preview_add_ref(this: *mut c_void) -> u32 {
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    (*handler)
        .refs
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |r| {
            Some(r.saturating_add(1))
        })
        .unwrap_or(u32::MAX)
        .saturating_add(1)
}

unsafe extern "system" fn preview_release(this: *mut c_void) -> u32 {
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    let refs = (*handler).refs.fetch_sub(1, Ordering::SeqCst) - 1;
    if refs == 0 {
        // Tear down in Unload order, then free. The child window
        // holds a raw pointer back to us, so it must die first.
        preview_teardown(handler);
        drop(Box::from_raw(handler));
        OBJECT_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
    refs
}

/// Destroy the child window and release stream/site. Shared by
/// `Unload` and final `Release`. Does not touch the refcount.
unsafe fn preview_teardown(handler: *mut PreviewHandler) {
    #[cfg(windows)]
    preview_window::destroy(handler);
    (*handler).child = 0;
    replace_com_ptr(&mut (*handler).stream, std::ptr::null_mut());
    replace_com_ptr(&mut (*handler).site, std::ptr::null_mut());
    (*handler).file_path = None;
    (*handler).pixels = None;
    (*handler).bgra = Vec::new();
    (*handler).preview_started = false;
    (*handler).parent = 0;
}

/// Per-slot IUnknown wrappers: each interface pointer is offset
/// from the object head, so its vtable needs entry points that
/// recover the object from that slot.
macro_rules! preview_slot_wrappers {
    ($qi:ident, $add_ref:ident, $release:ident, $slot:expr) => {
        unsafe extern "system" fn $qi(
            this: *mut c_void,
            iid: *const Guid,
            out: *mut *mut c_void,
        ) -> HResult {
            preview_qi(preview_from_slot(this, $slot) as *mut c_void, iid, out)
        }
        unsafe extern "system" fn $add_ref(this: *mut c_void) -> u32 {
            preview_add_ref(preview_from_slot(this, $slot) as *mut c_void)
        }
        unsafe extern "system" fn $release(this: *mut c_void) -> u32 {
            preview_release(preview_from_slot(this, $slot) as *mut c_void)
        }
    };
}
preview_slot_wrappers!(
    preview_qi_stream,
    preview_add_ref_stream,
    preview_release_stream,
    SLOT_STREAM
);
preview_slot_wrappers!(
    preview_qi_file,
    preview_add_ref_file,
    preview_release_file,
    SLOT_FILE
);
preview_slot_wrappers!(
    preview_qi_site,
    preview_add_ref_site,
    preview_release_site,
    SLOT_SITE
);
preview_slot_wrappers!(
    preview_qi_ole_window,
    preview_add_ref_ole_window,
    preview_release_ole_window,
    SLOT_OLE_WINDOW
);
preview_slot_wrappers!(
    preview_qi_visuals,
    preview_add_ref_visuals,
    preview_release_visuals,
    SLOT_VISUALS
);

unsafe extern "system" fn preview_initialize_stream(
    this: *mut c_void,
    stream: *mut c_void,
    _mode: u32,
) -> HResult {
    if stream.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_STREAM);
    replace_com_ptr(&mut (*handler).stream, stream);
    (*handler).file_path = None;
    S_OK
}

/// Read a NUL-terminated wide string, capped so a hostile or
/// buggy host cannot make us scan unbounded memory.
unsafe fn read_wide_string(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..32_768 {
        let unit = *ptr.add(i);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        None
    } else {
        Some(units)
    }
}

fn path_from_wide(units: &[u16]) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        std::path::PathBuf::from(std::ffi::OsString::from_wide(units))
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from(String::from_utf16_lossy(units))
    }
}

unsafe extern "system" fn preview_initialize_file(
    this: *mut c_void,
    path: *const u16,
    _mode: u32,
) -> HResult {
    let Some(units) = read_wide_string(path) else {
        return E_POINTER;
    };
    let handler = preview_from_slot(this, SLOT_FILE);
    replace_com_ptr(&mut (*handler).stream, std::ptr::null_mut());
    (*handler).file_path = Some(path_from_wide(&units));
    S_OK
}

unsafe extern "system" fn preview_set_site(this: *mut c_void, site: *mut c_void) -> HResult {
    let handler = preview_from_slot(this, SLOT_SITE);
    replace_com_ptr(&mut (*handler).site, site);
    S_OK
}

unsafe extern "system" fn preview_get_site(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let handler = preview_from_slot(this, SLOT_SITE);
    let site = (*handler).site;
    if site.is_null() {
        return E_FAIL;
    }
    let vtbl = *(site as *const *const IUnknownVtbl);
    ((*vtbl).query_interface)(site, iid, out)
}

unsafe extern "system" fn preview_get_window(this: *mut c_void, out: *mut isize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_OLE_WINDOW);
    let hwnd = if (*handler).child != 0 {
        (*handler).child
    } else {
        (*handler).parent
    };
    *out = hwnd;
    if hwnd == 0 {
        E_FAIL
    } else {
        S_OK
    }
}

unsafe extern "system" fn preview_context_sensitive_help(
    _this: *mut c_void,
    _enter_mode: i32,
) -> HResult {
    S_OK // no context-sensitive help mode to enter or leave
}

unsafe extern "system" fn preview_set_window(
    this: *mut c_void,
    parent: isize,
    rect: *const PreviewRect,
) -> HResult {
    if rect.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    (*handler).parent = parent;
    (*handler).rect = *rect;
    #[cfg(windows)]
    {
        if (*handler).child != 0 {
            preview_window::reparent_and_move(handler);
        } else if (*handler).preview_started && parent != 0 {
            // DoPreview ran before SetWindow; create now.
            if !preview_window::create(handler) {
                return E_FAIL;
            }
        }
    }
    S_OK
}

unsafe extern "system" fn preview_set_rect(this: *mut c_void, rect: *const PreviewRect) -> HResult {
    if rect.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    (*handler).rect = *rect;
    #[cfg(windows)]
    preview_window::move_to_rect(handler);
    S_OK
}

/// Read the preview source bytes: the Initialize stream, or the
/// Initialize file (same 32 MiB cap as thumbnails — this runs
/// in Explorer's preview host process).
unsafe fn preview_source_bytes(handler: *mut PreviewHandler) -> Option<Vec<u8>> {
    let stream = (*handler).stream;
    if !stream.is_null() {
        return read_stream_all(stream);
    }
    let path = (*handler).file_path.as_ref()?;
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > MAX_THUMBNAIL_STREAM_BYTES as u64 {
        return None;
    }
    // Bounded read: metadata-then-read raced a growing file into
    // an unbounded allocation inside Explorer's process.
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_THUMBNAIL_STREAM_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() > MAX_THUMBNAIL_STREAM_BYTES {
        return None;
    }
    Some(data)
}

unsafe extern "system" fn preview_do_preview(this: *mut c_void) -> HResult {
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    let Some(decoder) = THUMBNAIL_DECODER.get() else {
        return E_NOTIMPL;
    };
    let Some(data) = preview_source_bytes(handler) else {
        return E_FAIL; // not initialized, or source unreadable
    };
    let cx = preview_decode_dimension((*handler).rect);
    // Same panic boundary as GetThumbnail (see there).
    let decoded = std::panic::catch_unwind(|| decoder(&data, cx));
    let pixels = match decoded {
        Ok(Some(pixels)) => pixels,
        _ => return E_FAIL,
    };
    if pixels.width == 0
        || pixels.height == 0
        || pixels.width > cx
        || pixels.height > cx
        || pixels.argb.len() != (pixels.width as usize) * (pixels.height as usize)
    {
        return E_FAIL;
    }
    (*handler).pixels = Some(pixels);
    (*handler).bgra = Vec::new(); // force recomposite on paint
    (*handler).preview_started = true;
    #[cfg(windows)]
    {
        if (*handler).parent != 0 {
            if (*handler).child == 0 && !preview_window::create(handler) {
                return E_FAIL;
            }
            preview_window::move_to_rect(handler);
            preview_window::invalidate(handler);
        }
    }
    S_OK
}

unsafe extern "system" fn preview_unload(this: *mut c_void) -> HResult {
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    preview_teardown(handler);
    (*handler).rect = PreviewRect::default();
    S_OK
}

unsafe extern "system" fn preview_set_focus(this: *mut c_void) -> HResult {
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    #[cfg(windows)]
    preview_window::set_focus(handler);
    #[cfg(not(windows))]
    let _ = handler;
    S_OK
}

unsafe extern "system" fn preview_query_focus(this: *mut c_void, out: *mut isize) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let handler = preview_from_slot(this, SLOT_PREVIEW);
    #[cfg(windows)]
    {
        let _ = handler;
        *out = preview_window::get_focus();
    }
    #[cfg(not(windows))]
    {
        *out = if (*handler).child != 0 {
            (*handler).child
        } else {
            (*handler).parent
        };
    }
    S_OK
}

unsafe extern "system" fn preview_translate_accelerator(
    _this: *mut c_void,
    msg: *mut c_void,
) -> HResult {
    if msg.is_null() {
        return E_POINTER;
    }
    // We handle no accelerators; S_FALSE tells the host to
    // process the keystroke itself.
    S_FALSE
}

unsafe extern "system" fn preview_set_background_color(this: *mut c_void, color: u32) -> HResult {
    let handler = preview_from_slot(this, SLOT_VISUALS);
    (*handler).bg_color = color;
    #[cfg(windows)]
    preview_window::invalidate(handler);
    S_OK
}

unsafe extern "system" fn preview_set_font(this: *mut c_void, font: *const LogFontW) -> HResult {
    let handler = preview_from_slot(this, SLOT_VISUALS);
    (*handler).font = if font.is_null() { None } else { Some(*font) };
    #[cfg(windows)]
    preview_window::invalidate(handler);
    S_OK
}

unsafe extern "system" fn preview_set_text_color(this: *mut c_void, color: u32) -> HResult {
    let handler = preview_from_slot(this, SLOT_VISUALS);
    (*handler).text_color = color;
    #[cfg(windows)]
    preview_window::invalidate(handler);
    S_OK
}

static PREVIEW_VTBL: IPreviewHandlerVtbl = IPreviewHandlerVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi,
        add_ref: preview_add_ref,
        release: preview_release,
    },
    set_window: preview_set_window,
    set_rect: preview_set_rect,
    do_preview: preview_do_preview,
    unload: preview_unload,
    set_focus: preview_set_focus,
    query_focus: preview_query_focus,
    translate_accelerator: preview_translate_accelerator,
};
static PREVIEW_STREAM_VTBL: IInitializeWithStreamVtbl = IInitializeWithStreamVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi_stream,
        add_ref: preview_add_ref_stream,
        release: preview_release_stream,
    },
    initialize: preview_initialize_stream,
};
static PREVIEW_FILE_VTBL: IInitializeWithFileVtbl = IInitializeWithFileVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi_file,
        add_ref: preview_add_ref_file,
        release: preview_release_file,
    },
    initialize: preview_initialize_file,
};
static PREVIEW_SITE_VTBL: IObjectWithSiteVtbl = IObjectWithSiteVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi_site,
        add_ref: preview_add_ref_site,
        release: preview_release_site,
    },
    set_site: preview_set_site,
    get_site: preview_get_site,
};
static PREVIEW_OLE_WINDOW_VTBL: IOleWindowVtbl = IOleWindowVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi_ole_window,
        add_ref: preview_add_ref_ole_window,
        release: preview_release_ole_window,
    },
    get_window: preview_get_window,
    context_sensitive_help: preview_context_sensitive_help,
};
static PREVIEW_VISUALS_VTBL: IPreviewHandlerVisualsVtbl = IPreviewHandlerVisualsVtbl {
    base: IUnknownVtbl {
        query_interface: preview_qi_visuals,
        add_ref: preview_add_ref_visuals,
        release: preview_release_visuals,
    },
    set_background_color: preview_set_background_color,
    set_font: preview_set_font,
    set_text_color: preview_set_text_color,
};

impl PreviewHandler {
    /// Create with refcount 1 (the caller's reference).
    pub fn new() -> *mut PreviewHandler {
        OBJECT_COUNT.fetch_add(1, Ordering::SeqCst);
        Box::into_raw(Box::new(PreviewHandler {
            preview_vtbl: &PREVIEW_VTBL,
            stream_vtbl: &PREVIEW_STREAM_VTBL,
            file_vtbl: &PREVIEW_FILE_VTBL,
            site_vtbl: &PREVIEW_SITE_VTBL,
            ole_window_vtbl: &PREVIEW_OLE_WINDOW_VTBL,
            visuals_vtbl: &PREVIEW_VISUALS_VTBL,
            refs: AtomicU32::new(1),
            stream: std::ptr::null_mut(),
            site: std::ptr::null_mut(),
            file_path: None,
            parent: 0,
            child: 0,
            rect: PreviewRect::default(),
            pixels: None,
            bgra: Vec::new(),
            bgra_bg: 0,
            bg_color: 0x00ff_ffff,
            text_color: 0,
            font: None,
            preview_started: false,
        }))
    }
}

/// The preview child window (Windows only). The window class is
/// registered once per process; each handler creates one child
/// of the pane HWND and paints the decoded image fitted into
/// the client area. `GWLP_USERDATA` holds the handler pointer;
/// the handler destroys the window in `Unload`/`Release`
/// before it can be freed, and `WM_DESTROY` clears the
/// handler's child handle if Explorer tears the parent down
/// first.
#[cfg(windows)]
mod preview_window {
    use super::*;
    use std::sync::Once;

    type WndProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: Option<WndProc>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    #[repr(C)]
    struct CreateStructW {
        lp_create_params: *mut c_void,
        h_instance: isize,
        h_menu: isize,
        hwnd_parent: isize,
        cy: i32,
        cx: i32,
        y: i32,
        x: i32,
        style: i32,
        lpsz_name: *const u16,
        lpsz_class: *const u16,
        dw_ex_style: u32,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: isize,
        f_erase: i32,
        rc_paint: PreviewRect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_pels_per_meter: i32,
        y_pels_per_meter: i32,
        clr_used: u32,
        clr_important: u32,
    }

    const WM_DESTROY: u32 = 0x0002;
    const WM_SIZE: u32 = 0x0005;
    const WM_PAINT: u32 = 0x000f;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_NCCREATE: u32 = 0x0081;
    const GWLP_USERDATA: i32 = -21;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
    const CS_HREDRAW: u32 = 0x0002;
    const CS_VREDRAW: u32 = 0x0001;
    const IDC_ARROW: usize = 32512;
    const SRCCOPY: u32 = 0x00cc_0020;
    const HALFTONE: i32 = 4;
    const TRANSPARENT: i32 = 1;
    const DT_CENTER: u32 = 0x0000_0001;
    const DT_VCENTER: u32 = 0x0000_0004;
    const DT_SINGLELINE: u32 = 0x0000_0020;

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(wnd_class: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn MoveWindow(hwnd: isize, x: i32, y: i32, w: i32, h: i32, repaint: i32) -> i32;
        fn SetParent(hwnd: isize, parent: isize) -> isize;
        fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
        fn InvalidateRect(hwnd: isize, rect: *const PreviewRect, erase: i32) -> i32;
        fn GetClientRect(hwnd: isize, rect: *mut PreviewRect) -> i32;
        fn BeginPaint(hwnd: isize, paint: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, paint: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, rect: *const PreviewRect, brush: isize) -> i32;
        fn LoadCursorW(instance: isize, cursor_name: *const u16) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetFocus(hwnd: isize) -> isize;
        fn GetFocus() -> isize;
        fn DrawTextW(
            hdc: isize,
            text: *const u16,
            count: i32,
            rect: *mut PreviewRect,
            format: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> isize;
        fn DeleteObject(obj: isize) -> i32;
        fn StretchDIBits(
            hdc: isize,
            x_dest: i32,
            y_dest: i32,
            dest_width: i32,
            dest_height: i32,
            x_src: i32,
            y_src: i32,
            src_width: i32,
            src_height: i32,
            bits: *const c_void,
            bmi: *const BitmapInfoHeader,
            color_use: u32,
            rop: u32,
        ) -> i32;
        fn SetStretchBltMode(hdc: isize, mode: i32) -> i32;
        fn SetBrushOrgEx(hdc: isize, x: i32, y: i32, point: *mut c_void) -> i32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn CreateFontIndirectW(font: *const LogFontW) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
    }

    fn class_name() -> Vec<u16> {
        "CrabbyFilesPreviewHandler\0".encode_utf16().collect()
    }

    fn ensure_class_registered() {
        static REGISTER: Once = Once::new();
        REGISTER.call_once(|| unsafe {
            let name = class_name();
            let class = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: Some(preview_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: super::module_handle(),
                h_icon: 0,
                h_cursor: LoadCursorW(0, IDC_ARROW as *const u16),
                hbr_background: 0, // we paint the background
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: name.as_ptr(),
                h_icon_sm: 0,
            };
            RegisterClassExW(&class);
        });
    }

    /// Create the child window under the stored parent/rect.
    /// Returns false when there is no parent or creation fails.
    pub unsafe fn create(handler: *mut PreviewHandler) -> bool {
        if (*handler).parent == 0 {
            return false;
        }
        ensure_class_registered();
        let name = class_name();
        let rect = (*handler).rect;
        let child = CreateWindowExW(
            0,
            name.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
            rect.left,
            rect.top,
            rect.width().max(0),
            rect.height().max(0),
            (*handler).parent,
            0,
            super::module_handle(),
            handler as *mut c_void,
        );
        if child == 0 {
            return false;
        }
        (*handler).child = child;
        ShowWindow(child, 5 /* SW_SHOW */);
        true
    }

    pub unsafe fn destroy(handler: *mut PreviewHandler) {
        let child = (*handler).child;
        if child != 0 {
            (*handler).child = 0;
            DestroyWindow(child);
        }
    }

    pub unsafe fn reparent_and_move(handler: *mut PreviewHandler) {
        if (*handler).child != 0 && (*handler).parent != 0 {
            SetParent((*handler).child, (*handler).parent);
        }
        move_to_rect(handler);
    }

    pub unsafe fn move_to_rect(handler: *mut PreviewHandler) {
        let child = (*handler).child;
        if child != 0 {
            let rect = (*handler).rect;
            MoveWindow(
                child,
                rect.left,
                rect.top,
                rect.width().max(0),
                rect.height().max(0),
                1,
            );
        }
    }

    pub unsafe fn invalidate(handler: *mut PreviewHandler) {
        if (*handler).child != 0 {
            InvalidateRect((*handler).child, std::ptr::null(), 0);
        }
    }

    pub unsafe fn set_focus(handler: *mut PreviewHandler) {
        let target = if (*handler).child != 0 {
            (*handler).child
        } else {
            (*handler).parent
        };
        if target != 0 {
            SetFocus(target);
        }
    }

    pub unsafe fn get_focus() -> isize {
        GetFocus()
    }

    unsafe fn paint(handler: *mut PreviewHandler, hwnd: isize) {
        let mut ps = PaintStruct {
            hdc: 0,
            f_erase: 0,
            rc_paint: PreviewRect::default(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0; 32],
        };
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let mut client = PreviewRect::default();
        GetClientRect(hwnd, &mut client);
        let brush = CreateSolidBrush((*handler).bg_color);
        if brush != 0 {
            FillRect(hdc, &client, brush);
            DeleteObject(brush);
        }
        match &(*handler).pixels {
            Some(pixels) => {
                // Recomposite when the background changed since
                // the cache was built (visuals can arrive after
                // DoPreview).
                let expected = (pixels.width as usize) * (pixels.height as usize) * 4;
                if (*handler).bgra.len() != expected || (*handler).bgra_bg != (*handler).bg_color {
                    let bg = (*handler).bg_color;
                    let mut bgra = Vec::with_capacity(expected);
                    for &argb in &pixels.argb {
                        bgra.extend_from_slice(&composite_over_bg(argb, bg));
                    }
                    (*handler).bgra = bgra;
                    (*handler).bgra_bg = bg;
                }
                let dest = fit_rect(client.width(), client.height(), pixels.width, pixels.height);
                if dest.width() > 0 && dest.height() > 0 {
                    let header = BitmapInfoHeader {
                        size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                        width: pixels.width as i32,
                        height: -(pixels.height as i32), // top-down
                        planes: 1,
                        bit_count: 32,
                        compression: 0, // BI_RGB
                        size_image: 0,
                        x_pels_per_meter: 0,
                        y_pels_per_meter: 0,
                        clr_used: 0,
                        clr_important: 0,
                    };
                    SetStretchBltMode(hdc, HALFTONE);
                    SetBrushOrgEx(hdc, 0, 0, std::ptr::null_mut());
                    StretchDIBits(
                        hdc,
                        dest.left,
                        dest.top,
                        dest.width(),
                        dest.height(),
                        0,
                        0,
                        pixels.width as i32,
                        pixels.height as i32,
                        (*handler).bgra.as_ptr() as *const c_void,
                        &header,
                        0, // DIB_RGB_COLORS
                        SRCCOPY,
                    );
                }
            }
            None => {
                // Window exists but nothing decoded yet (host
                // showed us early): honest placeholder in the
                // host's colors/font.
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, (*handler).text_color);
                let font = (*handler)
                    .font
                    .as_ref()
                    .map(|font| CreateFontIndirectW(font))
                    .unwrap_or(0);
                let old_font = if font != 0 {
                    SelectObject(hdc, font)
                } else {
                    0
                };
                let text: Vec<u16> = "No preview available".encode_utf16().collect();
                let mut rect = client;
                DrawTextW(
                    hdc,
                    text.as_ptr(),
                    text.len() as i32,
                    &mut rect,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
                if font != 0 {
                    SelectObject(hdc, old_font);
                    DeleteObject(font);
                }
            }
        }
        EndPaint(hwnd, &ps);
    }

    unsafe extern "system" fn preview_wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_NCCREATE => {
                let create = l_param as *const CreateStructW;
                if !create.is_null() {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, (*create).lp_create_params as isize);
                }
                DefWindowProcW(hwnd, msg, w_param, l_param)
            }
            WM_PAINT => {
                let handler = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut PreviewHandler;
                if handler.is_null() {
                    DefWindowProcW(hwnd, msg, w_param, l_param)
                } else {
                    paint(handler, hwnd);
                    0
                }
            }
            WM_ERASEBKGND => 1, // WM_PAINT fills the background
            WM_SIZE => {
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            WM_DESTROY => {
                let handler = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut PreviewHandler;
                if !handler.is_null() && (*handler).child == hwnd {
                    (*handler).child = 0;
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                DefWindowProcW(hwnd, msg, w_param, l_param)
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }
}

/// Class factory for both CLSIDs (thumbnail provider and
/// preview handler).
#[repr(C)]
pub struct ClassFactory {
    vtbl: *const IClassFactoryVtbl,
    refs: AtomicU32,
    clsid: Guid,
}

unsafe extern "system" fn factory_qi(
    this: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    let iid = &*iid;
    if *iid == IID_IUNKNOWN || *iid == IID_ICLASS_FACTORY {
        *out = this;
        factory_add_ref(this);
        S_OK
    } else {
        *out = std::ptr::null_mut();
        E_NOINTERFACE
    }
}
unsafe extern "system" fn factory_add_ref(this: *mut c_void) -> u32 {
    let factory = this as *mut ClassFactory;
    (*factory)
        .refs
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |r| {
            Some(r.saturating_add(1))
        })
        .unwrap_or(u32::MAX)
        .saturating_add(1)
}
unsafe extern "system" fn factory_release(this: *mut c_void) -> u32 {
    let factory = this as *mut ClassFactory;
    let refs = (*factory).refs.fetch_sub(1, Ordering::SeqCst) - 1;
    if refs == 0 {
        drop(Box::from_raw(factory));
        OBJECT_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
    refs
}
unsafe extern "system" fn factory_create_instance(
    this: *mut c_void,
    outer: *mut c_void,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    if !outer.is_null() {
        return E_NOINTERFACE; // aggregation not supported
    }
    let factory = this as *mut ClassFactory;
    if (*factory).clsid == CLSID_PREVIEW {
        let handler = PreviewHandler::new();
        let hr = preview_qi(handler as *mut c_void, iid, out);
        preview_release(handler as *mut c_void);
        return hr;
    }
    let provider = ThumbnailProvider::new();
    let hr = provider_qi(provider as *mut c_void, iid, out);
    // QueryInterface took its own reference; drop the creator's.
    provider_release(provider as *mut c_void);
    hr
}
unsafe extern "system" fn factory_lock_server(_this: *mut c_void, lock: i32) -> HResult {
    if lock != 0 {
        LOCK_COUNT.fetch_add(1, Ordering::SeqCst);
    } else {
        LOCK_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
    S_OK
}

static FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    base: IUnknownVtbl {
        query_interface: factory_qi,
        add_ref: factory_add_ref,
        release: factory_release,
    },
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

/// Standard COM DLL entry point, re-exported as
/// `DllGetClassObject` by the `crabby-shell-dll` cdylib. Here
/// it is a plain function so it also type-checks (and is
/// unit-tested) in non-Windows builds.
///
/// # Safety
/// `clsid`, `iid`, and `out` must be valid pointers per COM rules.
pub unsafe fn dll_get_class_object(
    clsid: *const Guid,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if clsid.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    *out = std::ptr::null_mut();
    let clsid = *clsid;
    if clsid != CLSID_THUMBNAIL && clsid != CLSID_PREVIEW {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    OBJECT_COUNT.fetch_add(1, Ordering::SeqCst);
    let factory = Box::into_raw(Box::new(ClassFactory {
        vtbl: &FACTORY_VTBL,
        refs: AtomicU32::new(1),
        clsid,
    }));
    let hr = factory_qi(factory as *mut c_void, iid, out);
    factory_release(factory as *mut c_void);
    hr
}

/// S_OK when no objects or locks remain (DLL may unload).
pub fn dll_can_unload_now() -> HResult {
    if OBJECT_COUNT.load(Ordering::SeqCst) == 0 && LOCK_COUNT.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

/// Handle of the module this code is running in (the DLL when
/// loaded by Explorer/regsvr32, the exe/test binary otherwise),
/// via `GetModuleHandleExW(FROM_ADDRESS)` so no `DllMain`
/// bookkeeping is needed. 0 on failure.
#[cfg(windows)]
fn module_handle() -> isize {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut isize) -> i32;
    }
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
    let mut module: isize = 0;
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            module_handle as *const u16,
            &mut module,
        )
    };
    if ok == 0 {
        0
    } else {
        module
    }
}

/// Path of the module this code is running in; see
/// [`module_handle`].
#[cfg(windows)]
fn module_path() -> Option<std::path::PathBuf> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleFileNameW(module: isize, buf: *mut u16, size: u32) -> u32;
    }
    let module = module_handle();
    if module == 0 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    loop {
        let len = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 {
            return None;
        }
        if (len as usize) < buf.len() {
            buf.truncate(len as usize);
            return Some(std::path::PathBuf::from(String::from_utf16_lossy(&buf)));
        }
        if buf.len() >= 32 * 1024 {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// `DllRegisterServer`: write the per-user (`HKCU`) thumbnail +
/// preview handler registration pointing at this DLL. Same plan
/// the app writes from Settings → System; `regsvr32
/// crabby_shell.dll` needs no admin rights. The DLL is expected
/// beside `crabbyfiles.exe`; the plan derives the DLL path from
/// the sibling exe path, so registration always names the DLL
/// that is actually running this code.
pub fn dll_register_server() -> HResult {
    #[cfg(windows)]
    {
        use super::shell::{reg_write, windows_registry_plan, ShellOptions};
        let Some(dll) = module_path() else {
            return E_FAIL;
        };
        let exe = dll
            .parent()
            .map(|dir| dir.join("crabbyfiles.exe"))
            .unwrap_or_else(|| std::path::PathBuf::from("crabbyfiles.exe"));
        let options = ShellOptions {
            default_file_manager: false,
            context_menus: false,
            thumbnail_preview_handlers: true,
        };
        for value in windows_registry_plan(&exe, options) {
            if reg_write(&value).is_err() {
                return E_FAIL;
            }
        }
        S_OK
    }
    #[cfg(not(windows))]
    {
        E_NOTIMPL
    }
}

/// `DllUnregisterServer`: remove the handler keys
/// [`dll_register_server`] wrote (CLSID keys, ShellEx entries,
/// PreviewHandlers list value; the shared removals plan also
/// cleans stale pre-rename UnifyExplorer keys). Context menus /
/// default-handler registration owned by the app are left alone.
pub fn dll_unregister_server() -> HResult {
    #[cfg(windows)]
    {
        use super::shell::{
            reg_delete_tree, reg_delete_value, windows_registry_removals, ShellOptions,
            PREVIEW_CLSID,
        };
        let options_off = ShellOptions {
            default_file_manager: false,
            context_menus: false,
            thumbnail_preview_handlers: true,
        };
        for key in windows_registry_removals(options_off) {
            reg_delete_tree(&key);
        }
        reg_delete_value(
            r"Software\Microsoft\Windows\CurrentVersion\PreviewHandlers",
            PREVIEW_CLSID,
        );
        S_OK
    }
    #[cfg(not(windows))]
    {
        E_NOTIMPL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn premultiply_bgra_layout() {
        // Opaque red: bytes B,G,R,A.
        assert_eq!(premultiplied_bgra(0xffff_0000), [0, 0, 255, 255]);
        // Fully transparent: color channels zeroed.
        assert_eq!(premultiplied_bgra(0x00ff_8040), [0, 0, 0, 0]);
        // Half alpha white: ~128 per channel.
        assert_eq!(premultiplied_bgra(0x80ff_ffff), [128, 128, 128, 128]);
    }

    #[test]
    fn class_object_rejects_unknown_clsid_and_nulls() {
        let unknown = Guid::new(1, 2, 3, [4; 8]);
        let mut out: *mut c_void = std::ptr::null_mut();
        unsafe {
            assert_eq!(
                dll_get_class_object(&unknown, &IID_ICLASS_FACTORY, &mut out),
                CLASS_E_CLASSNOTAVAILABLE
            );
            assert!(out.is_null());
            assert_eq!(
                dll_get_class_object(std::ptr::null(), &IID_ICLASS_FACTORY, &mut out),
                E_POINTER
            );
        }
    }

    #[test]
    fn factory_creates_thumbnail_provider_with_both_interfaces() {
        unsafe {
            let mut factory: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                dll_get_class_object(&CLSID_THUMBNAIL, &IID_ICLASS_FACTORY, &mut factory),
                S_OK
            );
            assert!(!factory.is_null());
            let fvtbl = *(factory as *const *const IClassFactoryVtbl);
            let mut provider: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*fvtbl).create_instance)(
                    factory,
                    std::ptr::null_mut(),
                    &IID_ITHUMBNAIL_PROVIDER,
                    &mut provider,
                ),
                S_OK
            );
            assert!(!provider.is_null());
            // QI for IInitializeWithStream gives the second slot,
            // and QI back to IThumbnailProvider is identity-stable.
            let pvtbl = *(provider as *const *const IThumbnailProviderVtbl);
            let mut stream_iface: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*pvtbl).base.query_interface)(
                    provider,
                    &IID_IINITIALIZE_WITH_STREAM,
                    &mut stream_iface,
                ),
                S_OK
            );
            assert_ne!(stream_iface, provider);
            let svtbl = *(stream_iface as *const *const IInitializeWithStreamVtbl);
            let mut back: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*svtbl).base.query_interface)(stream_iface, &IID_ITHUMBNAIL_PROVIDER, &mut back),
                S_OK
            );
            assert_eq!(back, provider);
            // Unknown IID -> E_NOINTERFACE, out nulled.
            let mut none: *mut c_void = provider;
            assert_eq!(
                ((*pvtbl).base.query_interface)(provider, &IID_IPREVIEW_HANDLER, &mut none),
                E_NOINTERFACE
            );
            assert!(none.is_null());
            // Release all three references (create + two QIs);
            // the last one frees the object.
            ((*pvtbl).base.release)(back);
            ((*svtbl).base.release)(stream_iface);
            assert_eq!(((*pvtbl).base.release)(provider), 0);
            ((*fvtbl).base.release)(factory);
        }
    }

    /// Test decoder: `IMG`-prefixed data decodes to a 4x2 image,
    /// anything else fails. Registered once for this test binary
    /// (the thumbnail tests tolerate either state).
    fn fake_decoder(data: &[u8], _cx: u32) -> Option<ThumbnailPixels> {
        if data.starts_with(b"IMG") {
            Some(ThumbnailPixels {
                width: 4,
                height: 2,
                argb: vec![0xffff_0000; 8],
            })
        } else {
            None
        }
    }

    #[test]
    fn fit_rect_centers_and_preserves_aspect() {
        // Wide image in a square pane: full width, centered.
        assert_eq!(
            fit_rect(100, 100, 4, 2),
            PreviewRect {
                left: 0,
                top: 25,
                right: 100,
                bottom: 75
            }
        );
        // Tall image in a wide pane: full height, centered.
        assert_eq!(
            fit_rect(200, 100, 1, 2),
            PreviewRect {
                left: 75,
                top: 0,
                right: 125,
                bottom: 100
            }
        );
        // Exact fit and degenerate inputs.
        assert_eq!(
            fit_rect(40, 20, 4, 2),
            PreviewRect {
                left: 0,
                top: 0,
                right: 40,
                bottom: 20
            }
        );
        assert_eq!(fit_rect(0, 100, 4, 2), PreviewRect::default());
        assert_eq!(fit_rect(100, 100, 0, 2), PreviewRect::default());
        // Extreme aspect still yields at least 1px.
        assert_eq!(fit_rect(10, 10, 1000, 1).height(), 1);
    }

    #[test]
    fn preview_decode_dimension_clamps() {
        let rect = |w, h| PreviewRect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        assert_eq!(preview_decode_dimension(rect(0, 0)), 1024);
        assert_eq!(preview_decode_dimension(rect(100, 50)), 512);
        assert_eq!(preview_decode_dimension(rect(800, 600)), 800);
        assert_eq!(preview_decode_dimension(rect(9000, 100)), 4096);
    }

    #[test]
    fn composite_over_bg_resolves_alpha() {
        // Opaque red over white stays red (BGRA byte order).
        assert_eq!(
            composite_over_bg(0xffff_0000, 0x00ff_ffff),
            [0, 0, 255, 255]
        );
        // Transparent over COLORREF blue (0x00BBGGRR) shows blue.
        assert_eq!(
            composite_over_bg(0x0012_3456, 0x00ff_0000),
            [255, 0, 0, 255]
        );
        // Half-alpha black over white is mid gray.
        assert_eq!(
            composite_over_bg(0x8000_0000, 0x00ff_ffff),
            [127, 127, 127, 255]
        );
    }

    #[test]
    fn factory_creates_preview_handler_with_all_interfaces() {
        set_thumbnail_decoder(fake_decoder);
        unsafe {
            let mut factory: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                dll_get_class_object(&CLSID_PREVIEW, &IID_ICLASS_FACTORY, &mut factory),
                S_OK
            );
            let fvtbl = *(factory as *const *const IClassFactoryVtbl);
            let mut handler: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*fvtbl).create_instance)(
                    factory,
                    std::ptr::null_mut(),
                    &IID_IPREVIEW_HANDLER,
                    &mut handler,
                ),
                S_OK
            );
            assert!(!handler.is_null());
            let hvtbl = *(handler as *const *const IPreviewHandlerVtbl);
            // Every advertised interface QIs to a distinct slot,
            // and QI back to IPreviewHandler is identity-stable.
            let mut slots = Vec::new();
            for iid in [
                IID_IINITIALIZE_WITH_STREAM,
                IID_IINITIALIZE_WITH_FILE,
                IID_IOBJECT_WITH_SITE,
                IID_IOLE_WINDOW,
                IID_IPREVIEW_HANDLER_VISUALS,
            ] {
                let mut iface: *mut c_void = std::ptr::null_mut();
                assert_eq!(
                    ((*hvtbl).base.query_interface)(handler, &iid, &mut iface),
                    S_OK
                );
                assert!(!iface.is_null() && iface != handler);
                assert!(!slots.contains(&iface));
                slots.push(iface);
                let mut back: *mut c_void = std::ptr::null_mut();
                let ivtbl = *(iface as *const *const IUnknownVtbl);
                assert_eq!(
                    ((*ivtbl).query_interface)(iface, &IID_IPREVIEW_HANDLER, &mut back),
                    S_OK
                );
                assert_eq!(back, handler);
                // `back` is the preview-slot pointer, so it is
                // released through the preview vtable.
                ((*hvtbl).base.release)(back);
            }
            // The thumbnail interface is not on this object.
            let mut none: *mut c_void = handler;
            assert_eq!(
                ((*hvtbl).base.query_interface)(handler, &IID_ITHUMBNAIL_PROVIDER, &mut none),
                E_NOINTERFACE
            );
            assert!(none.is_null());
            for iface in slots {
                let ivtbl = *(iface as *const *const IUnknownVtbl);
                ((*ivtbl).release)(iface);
            }
            assert_eq!(((*hvtbl).base.release)(handler), 0);
            ((*fvtbl).base.release)(factory);
        }
    }

    #[test]
    fn preview_handler_lifecycle_stream_site_window_unload() {
        set_thumbnail_decoder(fake_decoder);
        unsafe {
            let handler = PreviewHandler::new();
            let hvtbl = *(handler as *const *const IPreviewHandlerVtbl);
            let this = handler as *mut c_void;
            // DoPreview before Initialize fails cleanly.
            assert_eq!(((*hvtbl).do_preview)(this), E_FAIL);
            // Initialize with a stream over decodable data.
            let fake = Box::into_raw(Box::new(FakeStream {
                vtbl: &FAKE_VTBL,
                data: b"IMG-not-really".to_vec(),
                pos: 0,
                refs: AtomicU32::new(1),
            }));
            let mut stream_iface: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*hvtbl).base.query_interface)(
                    this,
                    &IID_IINITIALIZE_WITH_STREAM,
                    &mut stream_iface
                ),
                S_OK
            );
            let svtbl = *(stream_iface as *const *const IInitializeWithStreamVtbl);
            assert_eq!(
                ((*svtbl).initialize)(stream_iface, fake as *mut c_void, 0),
                S_OK
            );
            // Site round-trip (the fake stream doubles as a site
            // object: its QI returns itself).
            let mut site_iface: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*hvtbl).base.query_interface)(this, &IID_IOBJECT_WITH_SITE, &mut site_iface),
                S_OK
            );
            let site_vtbl = *(site_iface as *const *const IObjectWithSiteVtbl);
            let mut got_site: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*site_vtbl).get_site)(site_iface, &IID_IUNKNOWN, &mut got_site),
                E_FAIL
            );
            assert_eq!(
                ((*site_vtbl).set_site)(site_iface, fake as *mut c_void),
                S_OK
            );
            assert_eq!(
                ((*site_vtbl).get_site)(site_iface, &IID_IUNKNOWN, &mut got_site),
                S_OK
            );
            assert_eq!(got_site, fake as *mut c_void);
            fake_release(got_site);
            // Window + rect, then preview. Off Windows no child
            // window is created, but the decode/state must work.
            // On Windows DoPreview creates a real child window, so
            // the parent must be a real HWND (a fake one correctly
            // fails CreateWindowExW with E_FAIL - caught by CI).
            #[cfg(windows)]
            let parent_hwnd: isize = {
                #[link(name = "user32")]
                extern "system" {
                    fn CreateWindowExW(
                        ex_style: u32,
                        class_name: *const u16,
                        window_name: *const u16,
                        style: u32,
                        x: i32,
                        y: i32,
                        w: i32,
                        h: i32,
                        parent: isize,
                        menu: isize,
                        instance: isize,
                        param: *mut c_void,
                    ) -> isize;
                }
                let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
                let hwnd = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    0x8000_0000, // WS_POPUP, never shown
                    0,
                    0,
                    800,
                    600,
                    0,
                    0,
                    module_handle(),
                    std::ptr::null_mut(),
                );
                assert_ne!(hwnd, 0, "CreateWindowExW STATIC parent");
                hwnd
            };
            #[cfg(not(windows))]
            let parent_hwnd: isize = 0x1234;
            let rect = PreviewRect {
                left: 0,
                top: 0,
                right: 800,
                bottom: 600,
            };
            assert_eq!(((*hvtbl).set_window)(this, parent_hwnd, &rect), S_OK);
            assert_eq!(
                ((*hvtbl).set_window)(this, parent_hwnd, std::ptr::null()),
                E_POINTER
            );
            assert_eq!(((*hvtbl).do_preview)(this), S_OK);
            let pixels = (*handler).pixels.as_ref().expect("decoded");
            assert_eq!((pixels.width, pixels.height), (4, 2));
            let smaller = PreviewRect {
                left: 10,
                top: 10,
                right: 210,
                bottom: 110,
            };
            assert_eq!(((*hvtbl).set_rect)(this, &smaller), S_OK);
            assert_eq!((*handler).rect, smaller);
            // Focus/accelerator/visuals surface.
            assert_eq!(((*hvtbl).set_focus)(this), S_OK);
            let mut focus: isize = 0;
            assert_eq!(((*hvtbl).query_focus)(this, &mut focus), S_OK);
            #[cfg(not(windows))]
            assert_eq!(focus, parent_hwnd);
            assert_eq!(
                ((*hvtbl).translate_accelerator)(this, std::ptr::null_mut()),
                E_POINTER
            );
            let mut msg = [0u8; 48];
            assert_eq!(
                ((*hvtbl).translate_accelerator)(this, msg.as_mut_ptr() as *mut c_void),
                S_FALSE
            );
            let mut visuals: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*hvtbl).base.query_interface)(this, &IID_IPREVIEW_HANDLER_VISUALS, &mut visuals),
                S_OK
            );
            let vvtbl = *(visuals as *const *const IPreviewHandlerVisualsVtbl);
            assert_eq!(((*vvtbl).set_background_color)(visuals, 0x0020_2020), S_OK);
            assert_eq!((*handler).bg_color, 0x0020_2020);
            assert_eq!(((*vvtbl).set_text_color)(visuals, 0x00ff_ffff), S_OK);
            assert_eq!(((*vvtbl).set_font)(visuals, std::ptr::null()), S_OK);
            // IOleWindow reports the parent off Windows.
            let mut ole: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*hvtbl).base.query_interface)(this, &IID_IOLE_WINDOW, &mut ole),
                S_OK
            );
            let ovtbl = *(ole as *const *const IOleWindowVtbl);
            let mut hwnd: isize = 0;
            assert_eq!(((*ovtbl).get_window)(ole, &mut hwnd), S_OK);
            #[cfg(not(windows))]
            assert_eq!(hwnd, parent_hwnd);
            assert_eq!(((*ovtbl).context_sensitive_help)(ole, 1), S_OK);
            // Unload clears everything; a second DoPreview fails.
            assert_eq!(((*hvtbl).unload)(this), S_OK);
            assert!((*handler).pixels.is_none());
            assert_eq!(((*hvtbl).do_preview)(this), E_FAIL);
            // Release every interface reference we took.
            for iface in [stream_iface, site_iface, visuals, ole] {
                let ivtbl = *(iface as *const *const IUnknownVtbl);
                ((*ivtbl).release)(iface);
            }
            fake_release(fake as *mut c_void);
            assert_eq!(preview_release(this), 0);
            #[cfg(windows)]
            {
                #[link(name = "user32")]
                extern "system" {
                    fn DestroyWindow(hwnd: isize) -> i32;
                }
                DestroyWindow(parent_hwnd);
            }
        }
    }

    #[test]
    fn preview_handler_file_initialize_and_undecodable() {
        set_thumbnail_decoder(fake_decoder);
        let dir = std::env::temp_dir().join(format!("crabby-preview-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.img");
        let bad = dir.join("bad.img");
        std::fs::write(&good, b"IMG-data").unwrap();
        std::fs::write(&bad, b"nope").unwrap();
        unsafe {
            let handler = PreviewHandler::new();
            let this = handler as *mut c_void;
            let hvtbl = *(handler as *const *const IPreviewHandlerVtbl);
            let mut file_iface: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*hvtbl).base.query_interface)(this, &IID_IINITIALIZE_WITH_FILE, &mut file_iface),
                S_OK
            );
            let fvtbl = *(file_iface as *const *const IInitializeWithFileVtbl);
            let wide = |path: &std::path::Path| -> Vec<u16> {
                path.to_string_lossy().encode_utf16().chain([0]).collect()
            };
            assert_eq!(
                ((*fvtbl).initialize)(file_iface, std::ptr::null(), 0),
                E_POINTER
            );
            assert_eq!(
                ((*fvtbl).initialize)(file_iface, wide(&bad).as_ptr(), 0),
                S_OK
            );
            assert_eq!(((*hvtbl).do_preview)(this), E_FAIL);
            assert_eq!(
                ((*fvtbl).initialize)(file_iface, wide(&good).as_ptr(), 0),
                S_OK
            );
            assert_eq!(((*hvtbl).do_preview)(this), S_OK);
            assert!((*handler).pixels.is_some());
            let ivtbl = *(file_iface as *const *const IUnknownVtbl);
            ((*ivtbl).release)(file_iface);
            assert_eq!(preview_release(this), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- Fake IStream over a byte vec, for read_stream_all and
    //    GetThumbnail-without-HBITMAP coverage on any OS. --
    #[repr(C)]
    struct FakeStream {
        vtbl: *const IStreamVtbl,
        data: Vec<u8>,
        pos: usize,
        refs: AtomicU32,
    }
    unsafe extern "system" fn fake_qi(
        this: *mut c_void,
        _iid: *const Guid,
        out: *mut *mut c_void,
    ) -> HResult {
        *out = this;
        fake_add_ref(this);
        S_OK
    }
    unsafe extern "system" fn fake_add_ref(this: *mut c_void) -> u32 {
        (*(this as *mut FakeStream))
            .refs
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }
    unsafe extern "system" fn fake_release(this: *mut c_void) -> u32 {
        let refs = (*(this as *mut FakeStream))
            .refs
            .fetch_sub(1, Ordering::SeqCst)
            - 1;
        if refs == 0 {
            drop(Box::from_raw(this as *mut FakeStream));
        }
        refs
    }
    unsafe extern "system" fn fake_read(
        this: *mut c_void,
        buf: *mut c_void,
        count: u32,
        read: *mut u32,
    ) -> HResult {
        let fake = &mut *(this as *mut FakeStream);
        let n = (fake.data.len() - fake.pos).min(count as usize);
        std::ptr::copy_nonoverlapping(fake.data.as_ptr().add(fake.pos), buf as *mut u8, n);
        fake.pos += n;
        if !read.is_null() {
            *read = n as u32;
        }
        if n == 0 {
            S_FALSE
        } else {
            S_OK
        }
    }
    unsafe extern "system" fn fake_seek(
        this: *mut c_void,
        offset: i64,
        origin: u32,
        _new_pos: *mut u64,
    ) -> HResult {
        let fake = &mut *(this as *mut FakeStream);
        if origin == 0 {
            fake.pos = offset.max(0) as usize;
        }
        S_OK
    }
    unsafe extern "system" fn fake_notimpl2(_this: *mut c_void, _a: u32) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_write(
        _this: *mut c_void,
        _buf: *const c_void,
        _count: u32,
        _written: *mut u32,
    ) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_set_size(_this: *mut c_void, _size: u64) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_copy_to(
        _this: *mut c_void,
        _dest: *mut c_void,
        _count: u64,
        _read: *mut u64,
        _written: *mut u64,
    ) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_revert(_this: *mut c_void) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_lock(
        _this: *mut c_void,
        _offset: u64,
        _count: u64,
        _ty: u32,
    ) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_stat(
        _this: *mut c_void,
        _stat: *mut c_void,
        _flag: u32,
    ) -> HResult {
        E_NOTIMPL
    }
    unsafe extern "system" fn fake_clone(_this: *mut c_void, _out: *mut *mut c_void) -> HResult {
        E_NOTIMPL
    }
    static FAKE_VTBL: IStreamVtbl = IStreamVtbl {
        base: IUnknownVtbl {
            query_interface: fake_qi,
            add_ref: fake_add_ref,
            release: fake_release,
        },
        read: fake_read,
        write: fake_write,
        seek: fake_seek,
        set_size: fake_set_size,
        copy_to: fake_copy_to,
        commit: fake_notimpl2,
        revert: fake_revert,
        lock_region: fake_lock,
        unlock_region: fake_lock,
        stat: fake_stat,
        clone: fake_clone,
    };

    #[test]
    fn read_stream_all_reads_from_start_to_eof() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let fake = Box::into_raw(Box::new(FakeStream {
            vtbl: &FAKE_VTBL,
            data: data.clone(),
            pos: 12345, // cursor moved; reader must seek to 0
            refs: AtomicU32::new(1),
        }));
        unsafe {
            assert_eq!(read_stream_all(fake as *mut c_void), Some(data));
            assert_eq!(read_stream_all(std::ptr::null_mut()), None);
            fake_release(fake as *mut c_void);
        }
    }

    #[test]
    fn get_thumbnail_without_stream_or_decoder_fails_cleanly() {
        // No decoder is registered in the platform test binary
        // (only the DLL crate registers one), and this provider
        // has no stream either; both must be clean HRESULTs,
        // never a crash, with out-params reset.
        let provider = ThumbnailProvider::new();
        let mut hbmp: isize = 42;
        let mut alpha: u32 = 42;
        unsafe {
            let hr = provider_get_thumbnail(provider as *mut c_void, 256, &mut hbmp, &mut alpha);
            assert!(hr == E_NOTIMPL || hr == E_FAIL, "hr={hr:#x}");
            assert_eq!(hbmp, 0);
            assert_eq!(alpha, WTSAT_UNKNOWN);
            assert_eq!(
                provider_get_thumbnail(provider as *mut c_void, 0, &mut hbmp, &mut alpha),
                E_INVALIDARG
            );
            assert_eq!(
                provider_get_thumbnail(
                    provider as *mut c_void,
                    256,
                    std::ptr::null_mut(),
                    &mut alpha
                ),
                E_POINTER
            );
            provider_release(provider as *mut c_void);
        }
    }

    #[test]
    fn guid_canonical_roundtrip_matches_shell_clsids() {
        assert_eq!(
            CLSID_THUMBNAIL.to_canonical(),
            crate::shell::THUMBNAIL_CLSID
        );
        assert_eq!(CLSID_PREVIEW.to_canonical(), crate::shell::PREVIEW_CLSID);
        assert_eq!(
            Guid::parse(crate::shell::THUMBNAIL_CLSID),
            Some(CLSID_THUMBNAIL)
        );
        assert_eq!(
            Guid::parse(&CLSID_PREVIEW.to_canonical().to_lowercase()),
            Some(CLSID_PREVIEW)
        );
        for bad in [
            "",
            "{}",
            "{xyz}",
            "{7E3A9C41-5B2D-4F08-A6E1-9D2C4B8F105}",
            "{7E3A9C41-5B2D-4F08-A6E1-9D2C4B8F1057}-extra",
        ] {
            assert_eq!(Guid::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn hostile_rect_and_pixels() {
        let rect = PreviewRect {
            left: i32::MIN,
            top: i32::MAX,
            right: i32::MAX,
            bottom: i32::MIN,
        };
        assert_eq!(rect.width(), i32::MAX);
        assert_eq!(rect.height(), i32::MIN);
        let n = rect.normalized();
        assert!(n.width() >= 0 && n.height() >= 0);
        assert!(!ThumbnailPixels {
            width: u32::MAX,
            height: u32::MAX,
            argb: vec![]
        }
        .validate(4096));
        assert!(!ThumbnailPixels {
            width: 2,
            height: 2,
            argb: vec![0; 3]
        }
        .validate(4096));
        assert!(ThumbnailPixels {
            width: 2,
            height: 2,
            argb: vec![0; 4]
        }
        .validate(4096));
    }
}

#[cfg(test)]
mod proof165_tests {
    use super::*;
    #[test]
    fn proof165_guid_mismatched_braces_refused() {
        let bare = "7E3A9C41-5B2D-4F08-A6E1-9D2C4B8F1057";
        assert!(Guid::parse(bare).is_some());
        assert!(Guid::parse(&format!("{{{bare}}}")).is_some());
        for bad in [
            format!("{{{bare}"),
            format!("{bare}}}"),
            format!("{{{{{bare}}}}}"),
        ] {
            assert_eq!(Guid::parse(&bad), None, "{bad}");
        }
    }
}
