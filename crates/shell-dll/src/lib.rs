//! `crabby_shell.dll` — Windows Explorer shell extension.
//!
//! Explorer thumbnail providers and preview handlers are
//! in-proc COM servers, so
//! they cannot live in `crabbyfiles.exe`; this cdylib is the
//! DLL that ships beside the exe (installer + zip; see
//! `packaging/windows/`). It is a thin composition layer:
//!
//! - the COM vtables, class factory, `IStream` reading,
//!   `HBITMAP` creation and registry plan live in
//!   `platform::windows_com` / `platform::shell`;
//! - image decoding lives in `render::image`;
//! - this crate wires the decoder into the thumbnail provider
//!   and the preview handler (`IPreviewHandler` & friends,
//!   painting the decoded image/PDF first page into Explorer's
//!   preview pane) and re-exports the four standard COM DLL
//!   entry points.
//!
//! Registration is per-user (`HKCU`, no admin): either from
//! the app (Settings → System thumbnail toggle, or
//! `crabbyfiles --register-shell`) or directly with
//! `regsvr32 crabby_shell.dll` / `regsvr32 /u crabby_shell.dll`.
//! See `docs/SHELL_INTEGRATION.md`.
//!
//! On non-Windows targets the entry points still compile and
//! export (as inert stubs returning `E_NOTIMPL` / delegating
//! to the platform logic, which itself stubs the registry and
//! `HBITMAP` parts) so `cargo check/test --workspace` passes
//! everywhere; only the Windows build is shipped.

use std::ffi::c_void;

use platform::windows_com::{self, Guid, HResult, ThumbnailPixels};

/// Decode `data` with our own image codecs (PNG/JPEG/GIF/
/// WebP/BMP/PPM, PDF first page) and scale down to fit
/// `cx` x `cx`, preserving aspect ratio, never upscaling.
/// Registered with `platform::windows_com` before Explorer
/// can create a thumbnail provider.
/// Explorer asks for at most a few hundred px; a hostile/huge
/// `cx` must not bless an unbounded thumbnail buffer.
const MAX_THUMBNAIL_CX: u32 = 4096;
const MAX_THUMBNAIL_PIXELS: usize = 16_777_216;

fn decode_thumbnail(data: &[u8], cx: u32) -> Option<ThumbnailPixels> {
    // Mirror the platform stream cap in the decoder itself:
    // a future caller handing over unbounded bytes must not
    // reach the image codecs with them.
    if cx == 0 || cx > MAX_THUMBNAIL_CX || data.len() > windows_com::MAX_THUMBNAIL_STREAM_BYTES {
        return None;
    }
    let image = render::image::decode_image(data).ok()?;
    if image.width == 0
        || image.height == 0
        || (image.width as usize)
            .checked_mul(image.height as usize)
            .is_none_or(|n| n != image.pixels.len())
    {
        return None;
    }
    thumbnail_pixels(image.thumbnail(cx, cx), cx)
}

fn thumbnail_pixels(thumb: render::image::Image, cx: u32) -> Option<ThumbnailPixels> {
    // Exact geometry or failure: an inconsistent decoder buffer
    // must not be padded/truncated into a false-ready thumbnail,
    // and the result must fit the requested bound.
    if thumb.width == 0
        || thumb.height == 0
        || cx == 0
        || cx > MAX_THUMBNAIL_CX
        || thumb.width > cx
        || thumb.height > cx
        || thumb.pixels.len() > MAX_THUMBNAIL_PIXELS
        || (thumb.width as usize)
            .checked_mul(thumb.height as usize)
            .is_none_or(|n| n != thumb.pixels.len())
    {
        return None;
    }
    Some(ThumbnailPixels {
        width: thumb.width,
        height: thumb.height,
        argb: thumb.pixels,
    })
}

fn ensure_decoder_registered() {
    windows_com::set_thumbnail_decoder(decode_thumbnail);
}

/// Standard COM entry point: Explorer asks for the class
/// factory for our thumbnail-provider / preview-handler CLSID.
/// The decoder is registered first so both handlers can decode.
///
/// # Safety
/// `clsid`, `iid`, and `out` must be valid pointers per COM rules.
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    clsid: *const Guid,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    ensure_decoder_registered();
    windows_com::dll_get_class_object(clsid, iid, out)
}

/// Standard COM entry point: `S_OK` when no provider/factory
/// objects or server locks remain and the DLL may unload.
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HResult {
    windows_com::dll_can_unload_now()
}

/// Standard COM entry point (`regsvr32 crabby_shell.dll`):
/// write the per-user handler registration pointing at this
/// DLL. See `platform::windows_com::dll_register_server`.
#[no_mangle]
pub extern "system" fn DllRegisterServer() -> HResult {
    ensure_decoder_registered();
    windows_com::dll_register_server()
}

/// Standard COM entry point (`regsvr32 /u crabby_shell.dll`):
/// remove the handler registration. See
/// `platform::windows_com::dll_unregister_server`.
#[no_mangle]
pub extern "system" fn DllUnregisterServer() -> HResult {
    windows_com::dll_unregister_server()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// COM object/lock counts are process-global, so tests that
    /// create objects or assert on DllCanUnloadNow must not run
    /// concurrently with each other.
    static COM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Minimal 2x1 24bpp BMP (red, green), bottom-up.
    fn tiny_bmp() -> Vec<u8> {
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&62u32.to_le_bytes()); // file size
        bmp.extend_from_slice(&[0; 4]); // reserved
        bmp.extend_from_slice(&54u32.to_le_bytes()); // pixel offset
        bmp.extend_from_slice(&40u32.to_le_bytes()); // DIB header size
        bmp.extend_from_slice(&2i32.to_le_bytes()); // width
        bmp.extend_from_slice(&1i32.to_le_bytes()); // height
        bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
        bmp.extend_from_slice(&24u16.to_le_bytes()); // bpp
        bmp.extend_from_slice(&[0; 24]); // compression..colors
                                         // One row, BGR per pixel + 2 bytes padding to 4.
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        bmp
    }

    #[test]
    fn decoder_decodes_and_never_upscales() {
        let pixels = decode_thumbnail(&tiny_bmp(), 256).expect("bmp decodes");
        assert_eq!((pixels.width, pixels.height), (2, 1));
        assert_eq!(pixels.argb, vec![0xffff_0000, 0xff00_ff00]);
        // cx smaller than the image scales down to fit.
        let small = decode_thumbnail(&tiny_bmp(), 1).expect("bmp decodes");
        assert_eq!((small.width, small.height), (1, 1));
        assert_eq!(small.argb.len(), 1);
    }

    #[test]
    fn decoder_rejects_garbage_and_zero_cx() {
        assert!(decode_thumbnail(b"not an image", 256).is_none());
        assert!(decode_thumbnail(&tiny_bmp(), 0).is_none());
        assert!(decode_thumbnail(&[], 256).is_none());
    }

    #[test]
    fn entry_points_are_callable_off_windows() {
        let _guard = COM_TEST_LOCK.lock().unwrap();
        // On Windows these would touch the registry; the test
        // suite runs on Linux, where register/unregister are
        // E_NOTIMPL stubs and unload is S_OK (no live objects
        // created by this test).
        #[cfg(not(windows))]
        {
            assert_eq!(DllRegisterServer(), windows_com::E_NOTIMPL);
            assert_eq!(DllUnregisterServer(), windows_com::E_NOTIMPL);
        }
        let mut out: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            DllGetClassObject(
                &windows_com::CLSID_THUMBNAIL,
                &windows_com::IID_ICLASS_FACTORY,
                &mut out,
            )
        };
        assert_eq!(hr, windows_com::S_OK);
        assert!(!out.is_null());
        assert_eq!(DllCanUnloadNow(), windows_com::S_FALSE);
        // Release the factory; now the DLL may unload
        // (COM_TEST_LOCK keeps other object-creating tests out).
        unsafe {
            let vtbl = *(out as *const *const windows_com::IClassFactoryVtbl);
            ((*vtbl).base.release)(out);
        }
        assert_eq!(DllCanUnloadNow(), windows_com::S_OK);
    }
    #[test]
    fn preview_handler_creates_through_dll_entry_point() {
        let _guard = COM_TEST_LOCK.lock().unwrap();
        // The preview CLSID must produce a real handler (not
        // E_NOTIMPL) with the decoder wired in by
        // DllGetClassObject, on any OS.
        let mut factory: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            DllGetClassObject(
                &windows_com::CLSID_PREVIEW,
                &windows_com::IID_ICLASS_FACTORY,
                &mut factory,
            )
        };
        assert_eq!(hr, windows_com::S_OK);
        unsafe {
            let fvtbl = *(factory as *const *const windows_com::IClassFactoryVtbl);
            let mut handler: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                ((*fvtbl).create_instance)(
                    factory,
                    std::ptr::null_mut(),
                    &windows_com::IID_IPREVIEW_HANDLER,
                    &mut handler,
                ),
                windows_com::S_OK
            );
            assert!(!handler.is_null());
            let hvtbl = *(handler as *const *const windows_com::IPreviewHandlerVtbl);
            // No Initialize yet: DoPreview fails cleanly.
            assert_eq!(((*hvtbl).do_preview)(handler), windows_com::E_FAIL);
            assert_eq!(((*hvtbl).unload)(handler), windows_com::S_OK);
            assert_eq!(((*hvtbl).base.release)(handler), 0);
            ((*fvtbl).base.release)(factory);
        }
    }

    #[test]
    fn proof43_thumbnail_rejects_inconsistent_pixels() {
        // A decoder image whose buffer does not match its geometry
        // must fail, not be padded/truncated into a false-ready
        // thumbnail.
        let short = render::image::Image {
            width: 2,
            height: 2,
            pixels: vec![0xff00_0000],
        };
        assert!(thumbnail_pixels(short, 256).is_none());
        let over = render::image::Image {
            width: 300,
            height: 1,
            pixels: vec![0; 300],
        };
        assert!(thumbnail_pixels(over, 256).is_none());
    }
    #[test]
    fn proof62_thumbnail_pixel_cap_regardless_of_cx() {
        // cx=u32::MAX must not bless an unbounded argb buffer.
        let huge = render::image::Image {
            width: 8192,
            height: 2049,
            pixels: vec![0; 8192 * 2049],
        };
        assert!(thumbnail_pixels(huge, u32::MAX).is_none());
        assert!(decode_thumbnail(&tiny_bmp(), u32::MAX).is_none());
    }
    #[test]
    fn proof85_thumbnail_cx_bound_enforced_in_helper() {
        let img = render::image::Image {
            width: 2,
            height: 1,
            pixels: vec![0, 0],
        };
        assert!(thumbnail_pixels(img.clone(), 0).is_none());
        assert!(thumbnail_pixels(img, MAX_THUMBNAIL_CX + 1).is_none());
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    #[test]
    fn proof169_thumbnail_data_cap_mirrors_stream_cap() {
        // The platform stream read caps at 32 MiB; the decoder
        // itself must refuse larger input rather than decode
        // whatever a future caller hands it.
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&62u32.to_le_bytes());
        bmp.extend_from_slice(&[0; 4]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes());
        bmp.extend_from_slice(&1i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&[0; 24]);
        bmp.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        assert!(decode_thumbnail(&bmp, 256).is_some());
        bmp.resize(32 * 1024 * 1024 + 1, 0);
        let len = bmp.len() as u32;
        bmp[2..6].copy_from_slice(&len.to_le_bytes());
        assert!(decode_thumbnail(&bmp, 256).is_none());
    }
}
