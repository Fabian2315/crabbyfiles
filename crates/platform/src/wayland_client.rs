//! Native Wayland client backend (Linux), std-only.
//!
//! Speaks the wire protocol directly over the compositor's Unix socket
//! using the codec in [`crate::wayland`]: registry handshake, binding
//! `wl_compositor` / `wl_shm` / `wl_seat` / `xdg_wm_base`, an
//! `xdg_toplevel` window, `wl_shm` buffers backed by `memfd_create` +
//! `mmap` (fd passed with `SCM_RIGHTS`), and pointer/keyboard events
//! translated into the unified [`Event`] model.
//!
//! Clipboard, primary selection, and drag-and-drop go through
//! `wl_data_device_manager` / `zwp_primary_selection_device_manager_v1`
//! when the compositor advertises them: selection source/offer, pipe
//! transfers, drag source (`start_drag`) and drop target.
//!
//! IME: `zwp_text_input_v3` when the compositor advertises it —
//! preedit (underlined in the focused field), commit, and
//! delete-surrounding with the protocol's double-buffered `done`
//! serial semantics; the compositor/IME draws the candidate
//! window at the cursor rectangle we report. Without text-input,
//! dead keys from the keymap run through our compose table.
//!
//! HiDPI: `wp_fractional_scale_v1` + `wp_viewporter` for true
//! fractional scaling (buffer at device pixels, viewport
//! destination at logical size), falling back to integer
//! `wl_output` scale / `preferred_buffer_scale` with
//! `wl_surface.set_buffer_scale`. Coordinates in this protocol are
//! already logical, so only the buffer size changes.
//!
//! Layer-shell: `zwlr_layer_shell_v1` is bound live when the
//! compositor advertises it (capped at v5; absence recorded for
//! honest fallback, e.g. GNOME), and
//! [`WaylandWindow::create_layer_surface`] creates/configures a
//! real layer surface on a second `wl_surface` with
//! configure/ack/closed driven through
//! [`crate::layer_shell::LayerLifecycle`].
//! [`WaylandWindow::present_layer_surface`] presents `wl_shm`
//! buffers to it (per-surface buffer pool, per-surface
//! fractional-scale + viewport when advertised, integer
//! buffer-scale fallback, frames deferred until configure /
//! buffer release), and pointer/keyboard input is routed by
//! entered surface into a separate layer event queue
//! ([`WaylandWindow::poll_layer_event`]) so panel input never
//! lands in the toplevel. The shell binary drives its taskbar
//! through the generic [`Window`] layer methods behind an
//! explicit opt-in (`CRABBY_SHELL_LAYER_TASKBAR=1`, default
//! off, ordinary-window fallback). Not wired yet: text-input/
//! IME on layer surfaces and popups; per-output placement is
//! available via `create_layer_surface_on_output` but the
//! shell does not choose an output yet. Mock-compositor
//! verified only; no real-compositor claim.
//!
//! Known limitations, honestly: no cursor
//! theming (`set_cursor` is a no-op), no touch, and key translation
//! uses a small xkb keymap parser with a US-evdev fallback rather
//! than full libxkbcommon. X11 remains the default backend;
//! select this one with `CRABBY_BACKEND=wayland`.

#![allow(non_camel_case_types, dead_code)]

use crate::dnd;
use crate::ime::{ComposeOutcome, ComposeState, DeadKey, TextInputV3State};
use crate::layer_shell::{
    self, plan_presentation, route_input_surface, InputRoute, LayerLifecycle, LayerState,
    LayerSurfaceConfig,
};
pub use crate::layer_shell::{LayerPresentOutcome, LayerSurfaceEvent};
use crate::wayland::{
    decode_handshake_event, decode_message, encode_bind, encode_get_registry, encode_sync,
    ArgReader, ArgWriter, Global, HandshakeEvent, IdAllocator, Message, WL_DISPLAY_ID,
};
use crate::{Event, Key, Modifiers, MouseButton, PlatformError, Window, WindowConfig};
use foundation::ScaleFactor;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// libc FFI (memfd/mmap/poll/sendmsg/recvmsg)
// ---------------------------------------------------------------------------

const POLLIN: c_int = 1;
const MSG_DONTWAIT: c_int = 0x40;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const MFD_CLOEXEC: c_uint = 0x0001;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_PRIVATE: c_int = 2;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Iovec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct Msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
struct Cmsghdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout_ms: c_int) -> c_int;
    fn sendmsg(fd: c_int, msg: *const Msghdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
    fn memfd_create(name: *const c_char, flags: c_uint) -> c_int;
    fn ftruncate(fd: c_int, length: i64) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, arg: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
}

const O_CLOEXEC: c_int = 0o2000000;
const O_NONBLOCK: c_int = 0o4000;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;

fn set_nonblocking(fd: RawFd) {
    unsafe {
        let flags = fcntl(fd, F_GETFL, 0);
        if flags >= 0 {
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
}

/// Write `bytes` to `fd` on a helper thread (selection/drag send events
/// must not block the UI loop on a slow reader), then close it.
fn write_fd_async(fd: RawFd, bytes: Vec<u8>) {
    // Bounded writer threads + payload: a peer repeatedly asking
    // for our selection must not spawn unbounded threads, each
    // holding a full copy of the payload.
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    if bytes.len() > crate::clipboard::MAX_CLIPBOARD_BYTES {
        unsafe { close(fd) };
        return;
    }
    if ACTIVE.fetch_add(1, Ordering::Relaxed) >= 16 {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
        unsafe { close(fd) };
        return;
    }
    let spawned = std::thread::Builder::new().spawn(move || {
        use std::io::Write;
        use std::os::unix::io::FromRawFd;
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = file.write_all(&bytes);
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    });
    if spawned.is_err() {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
        unsafe { close(fd) };
    }
}

fn cmsg_align(len: usize) -> usize {
    let align = std::mem::align_of::<usize>();
    (len + align - 1) & !(align - 1)
}

/// Send all of `bytes`, attaching `fd` (SCM_RIGHTS) to the first chunk.
fn send_with_fd(stream: &UnixStream, bytes: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let sock = stream.as_raw_fd();
    let mut sent = 0usize;
    let mut attach = fd;
    while sent < bytes.len() {
        let chunk = &bytes[sent..];
        let mut iov = Iovec {
            iov_base: chunk.as_ptr() as *mut c_void,
            iov_len: chunk.len(),
        };
        // Control buffer: cmsghdr + one fd, aligned.
        let control_len = cmsg_align(std::mem::size_of::<Cmsghdr>() + std::mem::size_of::<RawFd>());
        let mut control = vec![0u8; control_len];
        let mut msg = Msghdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        if let Some(raw) = attach {
            let cmsg = control.as_mut_ptr() as *mut Cmsghdr;
            unsafe {
                (*cmsg).cmsg_len = std::mem::size_of::<Cmsghdr>() + std::mem::size_of::<RawFd>();
                (*cmsg).cmsg_level = SOL_SOCKET;
                (*cmsg).cmsg_type = SCM_RIGHTS;
                let data = control
                    .as_mut_ptr()
                    .add(cmsg_align(std::mem::size_of::<Cmsghdr>()))
                    as *mut RawFd;
                *data = raw;
            }
            msg.msg_control = control.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = control_len;
        }
        let n = unsafe { sendmsg(sock, &msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "sendmsg wrote 0"));
        }
        sent += n as usize;
        attach = None; // fd rides only the first chunk
    }
    Ok(())
}

/// Receive one chunk; returns (bytes, fds received via SCM_RIGHTS).
fn recv_chunk(stream: &UnixStream, buf: &mut [u8]) -> io::Result<(usize, Vec<RawFd>)> {
    let mut iov = Iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    // Room for up to 8 fds in one message.
    let control_len = cmsg_align(std::mem::size_of::<Cmsghdr>() + 8 * std::mem::size_of::<RawFd>());
    let mut control = vec![0u8; control_len];
    let mut msg = Msghdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut c_void,
        msg_controllen: control_len,
        msg_flags: 0,
    };
    let n = unsafe { recvmsg(stream.as_raw_fd(), &mut msg, MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fds = Vec::new();
    if msg.msg_controllen >= std::mem::size_of::<Cmsghdr>() {
        let cmsg = control.as_ptr() as *const Cmsghdr;
        let (len, level, kind) =
            unsafe { ((*cmsg).cmsg_len, (*cmsg).cmsg_level, (*cmsg).cmsg_type) };
        if level == SOL_SOCKET && kind == SCM_RIGHTS && len > std::mem::size_of::<Cmsghdr>() {
            let data_off = cmsg_align(std::mem::size_of::<Cmsghdr>());
            let count = (len - data_off.min(len)) / std::mem::size_of::<RawFd>();
            for i in 0..count.min(8) {
                let p = unsafe {
                    control
                        .as_ptr()
                        .add(data_off + i * std::mem::size_of::<RawFd>())
                        as *const RawFd
                };
                fds.push(unsafe { *p });
            }
        }
    }
    Ok((n as usize, fds))
}

fn poll_readable(stream: &UnixStream, timeout: Duration) -> bool {
    let mut pfd = PollFd {
        fd: stream.as_raw_fd(),
        events: POLLIN as i16,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
    unsafe { poll(&mut pfd, 1, ms) > 0 && pfd.revents != 0 }
}

// ---------------------------------------------------------------------------
// Socket path
// ---------------------------------------------------------------------------

/// Resolve the compositor socket path from the environment values.
/// `$WAYLAND_DISPLAY` may be absolute or relative to `$XDG_RUNTIME_DIR`;
/// it defaults to `wayland-0`.
pub fn socket_path_from(
    display: Option<&str>,
    runtime_dir: Option<&str>,
) -> Result<PathBuf, PlatformError> {
    let display = display.filter(|d| !d.is_empty()).unwrap_or("wayland-0");
    if display.len() > 4096 || display.contains('\0') {
        return Err(PlatformError::NoDisplay(
            "WAYLAND_DISPLAY is implausible".into(),
        ));
    }
    let path = PathBuf::from(display);
    if path.is_absolute() {
        return Ok(path);
    }
    // A relative display name must stay inside the runtime dir:
    // `../../etc/...` is not a compositor socket name.
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PlatformError::NoDisplay(
            "WAYLAND_DISPLAY must not contain ..".into(),
        ));
    }
    match runtime_dir.filter(|d| !d.is_empty()) {
        Some(dir) if PathBuf::from(dir).is_absolute() => Ok(PathBuf::from(dir).join(path)),
        _ => Err(PlatformError::NoDisplay(
            "XDG_RUNTIME_DIR is not set (or not absolute) and WAYLAND_DISPLAY is not absolute"
                .into(),
        )),
    }
}

fn socket_path() -> Result<PathBuf, PlatformError> {
    socket_path_from(
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("XDG_RUNTIME_DIR").ok().as_deref(),
    )
}

// ---------------------------------------------------------------------------
// Opcodes
// ---------------------------------------------------------------------------

mod op {
    pub const COMPOSITOR_CREATE_SURFACE: u16 = 0;
    pub const COMPOSITOR_CREATE_REGION: u16 = 1;
    pub const SHM_CREATE_POOL: u16 = 0;
    pub const SHM_EVENT_FORMAT: u16 = 0;
    pub const SHM_POOL_CREATE_BUFFER: u16 = 0;
    pub const SHM_POOL_DESTROY: u16 = 1;
    pub const BUFFER_DESTROY: u16 = 0;
    pub const BUFFER_EVENT_RELEASE: u16 = 0;
    pub const SURFACE_DESTROY: u16 = 0;
    pub const SURFACE_ATTACH: u16 = 1;
    pub const SURFACE_DAMAGE: u16 = 2;
    pub const SURFACE_SET_INPUT_REGION: u16 = 5;
    pub const SURFACE_COMMIT: u16 = 6;
    pub const SURFACE_SET_BUFFER_SCALE: u16 = 8;
    pub const SURFACE_DAMAGE_BUFFER: u16 = 9;
    pub const SURFACE_EVENT_ENTER: u16 = 0;
    pub const SURFACE_EVENT_LEAVE: u16 = 1;
    pub const SURFACE_EVENT_PREFERRED_BUFFER_SCALE: u16 = 2;
    // wl_output events
    pub const OUTPUT_EVENT_SCALE: u16 = 3;
    // wp_fractional_scale_manager_v1 / wp_fractional_scale_v1
    pub const FRACTIONAL_MANAGER_GET_FRACTIONAL_SCALE: u16 = 1;
    pub const FRACTIONAL_SCALE_DESTROY: u16 = 0;
    pub const FRACTIONAL_SCALE_EVENT_PREFERRED_SCALE: u16 = 0;
    // wp_viewporter / wp_viewport
    pub const VIEWPORTER_GET_VIEWPORT: u16 = 1;
    pub const VIEWPORT_DESTROY: u16 = 0;
    pub const VIEWPORT_SET_DESTINATION: u16 = 2;
    // wl_region
    pub const REGION_DESTROY: u16 = 0;
    pub const REGION_ADD: u16 = 1;
    // zwp_text_input_manager_v3 / zwp_text_input_v3 requests
    pub const TEXT_INPUT_MANAGER_GET_TEXT_INPUT: u16 = 1;
    pub const TEXT_INPUT_ENABLE: u16 = 1;
    pub const TEXT_INPUT_DISABLE: u16 = 2;
    pub const TEXT_INPUT_SET_SURROUNDING_TEXT: u16 = 3;
    pub const TEXT_INPUT_SET_CONTENT_TYPE: u16 = 5;
    pub const TEXT_INPUT_SET_CURSOR_RECTANGLE: u16 = 6;
    pub const TEXT_INPUT_COMMIT: u16 = 7;
    // zwp_text_input_v3 events
    pub const TEXT_INPUT_EVENT_ENTER: u16 = 0;
    pub const TEXT_INPUT_EVENT_LEAVE: u16 = 1;
    pub const TEXT_INPUT_EVENT_PREEDIT_STRING: u16 = 2;
    pub const TEXT_INPUT_EVENT_COMMIT_STRING: u16 = 3;
    pub const TEXT_INPUT_EVENT_DELETE_SURROUNDING: u16 = 4;
    pub const TEXT_INPUT_EVENT_DONE: u16 = 5;
    pub const SEAT_GET_POINTER: u16 = 0;
    pub const SEAT_GET_KEYBOARD: u16 = 1;
    pub const SEAT_RELEASE: u16 = 3;
    pub const SEAT_EVENT_CAPABILITIES: u16 = 0;
    pub const POINTER_RELEASE: u16 = 1;
    pub const KEYBOARD_RELEASE: u16 = 0;
    pub const WM_BASE_DESTROY: u16 = 0;
    pub const WM_BASE_GET_XDG_SURFACE: u16 = 2;
    pub const WM_BASE_PONG: u16 = 3;
    pub const WM_BASE_EVENT_PING: u16 = 0;
    pub const XDG_SURFACE_DESTROY: u16 = 0;
    pub const XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
    pub const XDG_SURFACE_ACK_CONFIGURE: u16 = 3;
    pub const XDG_SURFACE_EVENT_CONFIGURE: u16 = 0;
    pub const TOPLEVEL_DESTROY: u16 = 0;
    pub const TOPLEVEL_SET_TITLE: u16 = 2;
    pub const TOPLEVEL_SET_APP_ID: u16 = 3;
    pub const TOPLEVEL_EVENT_CONFIGURE: u16 = 0;
    pub const TOPLEVEL_EVENT_CLOSE: u16 = 1;
    pub const POINTER_EVENT_ENTER: u16 = 0;
    pub const POINTER_EVENT_LEAVE: u16 = 1;
    pub const POINTER_EVENT_MOTION: u16 = 2;
    pub const POINTER_EVENT_BUTTON: u16 = 3;
    pub const POINTER_EVENT_AXIS: u16 = 4;
    pub const KEYBOARD_EVENT_KEYMAP: u16 = 0;
    pub const KEYBOARD_EVENT_ENTER: u16 = 1;
    pub const KEYBOARD_EVENT_LEAVE: u16 = 2;
    pub const KEYBOARD_EVENT_KEY: u16 = 3;
    pub const KEYBOARD_EVENT_MODIFIERS: u16 = 4;
    pub const KEYBOARD_EVENT_REPEAT_INFO: u16 = 5;
    // wl_data_device_manager
    pub const DDM_CREATE_DATA_SOURCE: u16 = 0;
    pub const DDM_GET_DATA_DEVICE: u16 = 1;
    // wl_data_device requests / events
    pub const DATA_DEVICE_START_DRAG: u16 = 0;
    pub const DATA_DEVICE_SET_SELECTION: u16 = 1;
    pub const DATA_DEVICE_EVENT_DATA_OFFER: u16 = 0;
    pub const DATA_DEVICE_EVENT_ENTER: u16 = 1;
    pub const DATA_DEVICE_EVENT_LEAVE: u16 = 2;
    pub const DATA_DEVICE_EVENT_MOTION: u16 = 3;
    pub const DATA_DEVICE_EVENT_DROP: u16 = 4;
    pub const DATA_DEVICE_EVENT_SELECTION: u16 = 5;
    // wl_data_offer requests / events
    pub const DATA_OFFER_ACCEPT: u16 = 0;
    pub const DATA_OFFER_RECEIVE: u16 = 1;
    pub const DATA_OFFER_DESTROY: u16 = 2;
    pub const DATA_OFFER_FINISH: u16 = 3;
    pub const DATA_OFFER_SET_ACTIONS: u16 = 4;
    pub const DATA_OFFER_EVENT_OFFER: u16 = 0;
    pub const DATA_OFFER_EVENT_SOURCE_ACTIONS: u16 = 1;
    pub const DATA_OFFER_EVENT_ACTION: u16 = 2;
    // wl_data_source requests / events
    pub const DATA_SOURCE_OFFER: u16 = 0;
    pub const DATA_SOURCE_DESTROY: u16 = 1;
    pub const DATA_SOURCE_SET_ACTIONS: u16 = 2;
    pub const DATA_SOURCE_EVENT_TARGET: u16 = 0;
    pub const DATA_SOURCE_EVENT_SEND: u16 = 1;
    pub const DATA_SOURCE_EVENT_CANCELLED: u16 = 2;
    pub const DATA_SOURCE_EVENT_DND_DROP_PERFORMED: u16 = 3;
    pub const DATA_SOURCE_EVENT_DND_FINISHED: u16 = 4;
    pub const DATA_SOURCE_EVENT_ACTION: u16 = 5;
    // zwp_primary_selection_device_manager_v1
    pub const PSM_CREATE_SOURCE: u16 = 0;
    pub const PSM_GET_DEVICE: u16 = 1;
    // zwp_primary_selection_device
    pub const PRIMARY_DEVICE_SET_SELECTION: u16 = 0;
    pub const PRIMARY_DEVICE_EVENT_DATA_OFFER: u16 = 0;
    pub const PRIMARY_DEVICE_EVENT_SELECTION: u16 = 1;
    // zwp_primary_selection_offer
    pub const PRIMARY_OFFER_RECEIVE: u16 = 0;
    pub const PRIMARY_OFFER_DESTROY: u16 = 1;
    pub const PRIMARY_OFFER_EVENT_OFFER: u16 = 0;
    // zwp_primary_selection_source
    pub const PRIMARY_SOURCE_OFFER: u16 = 0;
    pub const PRIMARY_SOURCE_DESTROY: u16 = 1;
    pub const PRIMARY_SOURCE_EVENT_SEND: u16 = 0;
    pub const PRIMARY_SOURCE_EVENT_CANCELLED: u16 = 1;
}

/// wl_data_device_manager dnd_action bits.
pub const DND_ACTION_COPY: u32 = dnd::WAYLAND_ACTION_COPY;
pub const DND_ACTION_MOVE: u32 = dnd::WAYLAND_ACTION_MOVE;
const TEXT_MIMES: [&str; 2] = ["text/plain;charset=utf-8", "text/plain"];

pub const SHM_FORMAT_ARGB8888: u32 = 0;
pub const SHM_FORMAT_XRGB8888: u32 = 1;
const SEAT_CAP_POINTER: u32 = 1;
const SEAT_CAP_KEYBOARD: u32 = 2;

// ---------------------------------------------------------------------------
// Keyboard translation
// ---------------------------------------------------------------------------

/// Parsed xkb keymap: xkb keycode (evdev + 8) -> keysym names by level.
#[derive(Clone, Debug, Default)]
pub struct Keymap {
    symbols: HashMap<u32, Vec<String>>,
}

impl Keymap {
    /// Parse the text keymap a compositor sends with `wl_keyboard.keymap`
    /// (format 1). Best-effort: understands `xkb_keycodes` `<NAME> = code;`
    /// and `xkb_symbols` `key <NAME> { [ sym, sym ] };` entries.
    pub fn parse(text: &str) -> Keymap {
        // Exact-enough grammar (proof149): ASCII space/tab
        // indentation only, canonical keycodes, first
        // definition wins (an appended duplicate must not
        // remap a key), empty levels stay NoSymbol at their
        // own level instead of shifting later symbols down,
        // and a format-spoofed symbol name poisons its whole
        // definition rather than being repaired.
        fn name_ok(name: &str) -> bool {
            !name.is_empty()
                && name.len() <= 16
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        let mut codes: HashMap<String, u32> = HashMap::new();
        let mut symbols: HashMap<u32, Vec<String>> = HashMap::new();
        for raw_line in text.split('\n') {
            let line = raw_line.trim_matches([' ', '\t']);
            // Keycode definitions: <AE01> = 10;
            if let Some(rest) = line.strip_prefix('<') {
                if let Some((name, rest)) = rest.split_once('>') {
                    let rest = rest.trim_start_matches([' ', '\t']);
                    if let Some(num) = rest.strip_prefix('=') {
                        let num = num.trim_start_matches([' ', '\t']);
                        if let Some(num) = num.strip_suffix(';') {
                            let canonical = !num.is_empty()
                                && num.bytes().all(|b| b.is_ascii_digit())
                                && !(num.len() > 1 && num.starts_with('0'));
                            if name_ok(name) && canonical {
                                if let Ok(code) = num.parse::<u32>() {
                                    if (8..=1023).contains(&code)
                                        && !codes.contains_key(name)
                                        && !codes.values().any(|&c| c == code)
                                    {
                                        codes.insert(name.to_string(), code);
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }
            // Symbol definitions: key <NAME> { [ sym, sym ] };
            // (a `symbols[Group1]=` prefix inside the braces is
            // tolerated by taking the last bracket pair).
            let Some(rest) = line
                .strip_prefix("key ")
                .or_else(|| line.strip_prefix("key\t"))
            else {
                continue;
            };
            let rest = rest.trim_start_matches([' ', '\t']);
            let Some(rest) = rest.strip_prefix('<') else {
                continue;
            };
            let Some((name, body)) = rest.split_once('>') else {
                continue;
            };
            if !name_ok(name) {
                continue;
            }
            let body = body.trim_start_matches([' ', '\t']);
            let Some(body) = body.strip_prefix('{') else {
                continue;
            };
            let Some(open) = body.rfind('[') else {
                continue;
            };
            let Some(close) = body[open..].find(']') else {
                continue;
            };
            let inner = &body[open + 1..open + close];
            let tail = body[open + close + 1..].trim_start_matches([' ', '\t']);
            let Some(tail) = tail.strip_prefix('}') else {
                continue;
            };
            if tail.trim_start_matches([' ', '\t']) != ";" {
                continue;
            }
            // The only prefix before the symbol list is empty or
            // `symbols[GroupN]=`; arbitrary junk (or an earlier
            // bracket pair the rfind would skip) is not repaired
            // into a mapping.
            let prefix = body[..open].trim_matches([' ', '\t']);
            let prefix_ok = prefix.is_empty()
                || prefix
                    .strip_prefix("symbols[Group")
                    .and_then(|rest| {
                        let (digit, rest) = rest.split_at_checked(1)?;
                        (matches!(digit, "1" | "2" | "3" | "4")
                            && rest.strip_prefix(']').is_some_and(|rest| {
                                rest.trim_matches([' ', '\t'])
                                    .strip_prefix('=')
                                    .is_some_and(|rest| rest.trim_matches([' ', '\t']).is_empty())
                            }))
                        .then_some(())
                    })
                    .is_some();
            if !prefix_ok {
                continue;
            }
            let mut syms: Vec<String> = Vec::new();
            let mut valid = true;
            for part in inner.split(',') {
                let sym = part.trim_matches([' ', '\t']);
                if sym.is_empty() {
                    syms.push("NoSymbol".to_string());
                } else if sym.len() <= 32
                    && sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    syms.push(sym.to_string());
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && syms.iter().any(|s| s != "NoSymbol") {
                if let Some(&code) = codes.get(name) {
                    symbols.entry(code).or_insert(syms);
                }
            }
        }
        Keymap { symbols }
    }

    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    fn symbol(&self, evdev_code: u32, level: usize) -> Option<&str> {
        let syms = self.symbols.get(&(evdev_code + 8))?;
        syms.get(level)
            .or_else(|| syms.first())
            .map(|s| s.as_str())
            .filter(|s| *s != "NoSymbol" && *s != "VoidSymbol")
    }
}

/// Map an xkb keysym name to a character, if it produces text.
fn keysym_char(name: &str) -> Option<char> {
    if name.chars().count() == 1 {
        return name.chars().next();
    }
    Some(match name {
        "space" => ' ',
        "exclam" => '!',
        "quotedbl" => '"',
        "numbersign" => '#',
        "dollar" => '$',
        "percent" => '%',
        "ampersand" => '&',
        "apostrophe" => '\'',
        "parenleft" => '(',
        "parenright" => ')',
        "asterisk" => '*',
        "plus" => '+',
        "comma" => ',',
        "minus" => '-',
        "period" => '.',
        "slash" => '/',
        "colon" => ':',
        "semicolon" => ';',
        "less" => '<',
        "equal" => '=',
        "greater" => '>',
        "question" => '?',
        "at" => '@',
        "bracketleft" => '[',
        "backslash" => '\\',
        "bracketright" => ']',
        "asciicircum" => '^',
        "underscore" => '_',
        "grave" => '`',
        "braceleft" => '{',
        "bar" => '|',
        "braceright" => '}',
        "asciitilde" => '~',
        "KP_0" => '0',
        "KP_1" => '1',
        "KP_2" => '2',
        "KP_3" => '3',
        "KP_4" => '4',
        "KP_5" => '5',
        "KP_6" => '6',
        "KP_7" => '7',
        "KP_8" => '8',
        "KP_9" => '9',
        "KP_Decimal" => '.',
        "KP_Add" => '+',
        "KP_Subtract" => '-',
        "KP_Multiply" => '*',
        "KP_Divide" => '/',
        "KP_Equal" => '=',
        _ => return None,
    })
}

fn keysym_special(name: &str) -> Option<Key> {
    Some(match name {
        "Return" | "KP_Enter" => Key::Enter,
        "Escape" => Key::Escape,
        "BackSpace" => Key::Backspace,
        "Delete" | "KP_Delete" => Key::Delete,
        "Tab" | "ISO_Left_Tab" => Key::Tab,
        "space" => Key::Space,
        "Left" | "KP_Left" => Key::Left,
        "Right" | "KP_Right" => Key::Right,
        "Up" | "KP_Up" => Key::Up,
        "Down" | "KP_Down" => Key::Down,
        "Home" | "KP_Home" => Key::Home,
        "End" | "KP_End" => Key::End,
        "Prior" | "KP_Prior" => Key::PageUp,
        "Next" | "KP_Next" => Key::PageDown,
        _ => {
            if let Some(n) = name.strip_prefix('F').and_then(|s| s.parse::<u8>().ok()) {
                if (1..=24).contains(&n) {
                    return Some(Key::F(n));
                }
            }
            return None;
        }
    })
}

/// US evdev fallback: (unshifted, shifted) characters for printable keys.
fn evdev_char(code: u32, shift: bool) -> Option<char> {
    let pair: (char, char) = match code {
        2 => ('1', '!'),
        3 => ('2', '@'),
        4 => ('3', '#'),
        5 => ('4', '$'),
        6 => ('5', '%'),
        7 => ('6', '^'),
        8 => ('7', '&'),
        9 => ('8', '*'),
        10 => ('9', '('),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16 => ('q', 'Q'),
        17 => ('w', 'W'),
        18 => ('e', 'E'),
        19 => ('r', 'R'),
        20 => ('t', 'T'),
        21 => ('y', 'Y'),
        22 => ('u', 'U'),
        23 => ('i', 'I'),
        24 => ('o', 'O'),
        25 => ('p', 'P'),
        26 => ('[', '{'),
        27 => (']', '}'),
        30 => ('a', 'A'),
        31 => ('s', 'S'),
        32 => ('d', 'D'),
        33 => ('f', 'F'),
        34 => ('g', 'G'),
        35 => ('h', 'H'),
        36 => ('j', 'J'),
        37 => ('k', 'K'),
        38 => ('l', 'L'),
        39 => (';', ':'),
        40 => ('\'', '"'),
        41 => ('`', '~'),
        43 => ('\\', '|'),
        44 => ('z', 'Z'),
        45 => ('x', 'X'),
        46 => ('c', 'C'),
        47 => ('v', 'V'),
        48 => ('b', 'B'),
        49 => ('n', 'N'),
        50 => ('m', 'M'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        57 => (' ', ' '),
        71 => ('7', '7'),
        72 => ('8', '8'),
        73 => ('9', '9'),
        74 => ('-', '-'),
        75 => ('4', '4'),
        76 => ('5', '5'),
        77 => ('6', '6'),
        78 => ('+', '+'),
        79 => ('1', '1'),
        80 => ('2', '2'),
        81 => ('3', '3'),
        82 => ('0', '0'),
        83 => ('.', '.'),
        55 => ('*', '*'),
        98 => ('/', '/'),
        _ => return None,
    };
    Some(if shift { pair.1 } else { pair.0 })
}

fn evdev_special(code: u32) -> Option<Key> {
    Some(match code {
        1 => Key::Escape,
        14 => Key::Backspace,
        15 => Key::Tab,
        28 | 96 => Key::Enter,
        57 => Key::Space,
        59..=68 => Key::F((code - 58) as u8),
        87 => Key::F(11),
        88 => Key::F(12),
        102 => Key::Home,
        103 => Key::Up,
        104 => Key::PageUp,
        105 => Key::Left,
        106 => Key::Right,
        107 => Key::End,
        108 => Key::Down,
        109 => Key::PageDown,
        111 => Key::Delete,
        _ => return None,
    })
}

/// Translate an evdev key code to a unified key, preferring the compositor
/// keymap and falling back to US evdev.
pub fn translate_key(keymap: &Keymap, evdev_code: u32, shift: bool, caps_lock: bool) -> Key {
    if let Some(sym) = keymap.symbol(evdev_code, usize::from(shift)) {
        if let Some(k) = keysym_special(sym) {
            return k;
        }
        if let Some(c) = keysym_char(sym) {
            let c = if c.is_alphabetic() && caps_lock && !shift {
                c.to_uppercase().next().unwrap_or(c)
            } else if c.is_alphabetic() && caps_lock && shift {
                c.to_lowercase().next().unwrap_or(c)
            } else {
                c
            };
            return if c == ' ' { Key::Space } else { Key::Char(c) };
        }
    }
    if let Some(k) = evdev_special(evdev_code) {
        return k;
    }
    match evdev_char(evdev_code, shift ^ caps_lock) {
        Some(' ') => Key::Space,
        Some(c) => {
            // Caps lock only affects letters, not digits/punctuation.
            let c = if caps_lock && !c.is_alphabetic() {
                evdev_char(evdev_code, shift).unwrap_or(c)
            } else {
                c
            };
            Key::Char(c)
        }
        None => Key::Unknown(evdev_code),
    }
}

/// xkb modifier mask (depressed) to unified modifiers, standard modmap:
/// Shift=1, Lock=2, Control=4, Mod1(Alt)=8, Mod4(Super)=64.
pub fn modifiers_from_xkb_mask(mask: u32) -> Modifiers {
    Modifiers {
        shift: mask & 1 != 0,
        ctrl: mask & 4 != 0,
        alt: mask & 8 != 0,
        meta: mask & 64 != 0,
    }
}

pub fn button_from_linux(code: u32) -> MouseButton {
    match code {
        0x110 => MouseButton::Left,
        0x111 => MouseButton::Right,
        0x112 => MouseButton::Middle,
        other => MouseButton::Other((other & 0xff) as u8),
    }
}

// ---------------------------------------------------------------------------
// Window
// ---------------------------------------------------------------------------

struct ShmBuffer {
    id: u32,
    ptr: *mut u8,
    len: usize,
    width: u32,
    height: u32,
    busy: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OfferKind {
    Selection,
    Drag,
    Primary,
}

struct OfferState {
    kind: OfferKind,
    mimes: Vec<String>,
    /// wl_data_offer.source_actions bits (v3), 0 when unknown.
    source_actions: u32,
    /// wl_data_offer.action: compositor-negotiated action.
    action: Option<dnd::DropAction>,
}

#[derive(Clone)]
enum SourceContent {
    Text(String),
    Files {
        paths: Vec<PathBuf>,
        cut: bool,
        /// Clipboard ownership offers every file target; a drag
        /// source offers uri-list + plain text only.
        clipboard: bool,
    },
}

impl SourceContent {
    fn mimes(&self) -> &'static [&'static str] {
        match self {
            SourceContent::Text(_) => &TEXT_MIMES,
            SourceContent::Files {
                clipboard: true, ..
            } => &[
                crate::clipboard::GNOME_COPIED_FILES,
                "text/uri-list",
                crate::clipboard::CRABBY_CLIP_TARGET,
                "text/plain;charset=utf-8",
                "text/plain",
            ],
            SourceContent::Files { .. } => &["text/uri-list", "text/plain;charset=utf-8"],
        }
    }
    fn bytes_for(&self, mime: &str) -> Option<Vec<u8>> {
        match self {
            SourceContent::Text(text) => {
                if TEXT_MIMES.contains(&mime) || mime == "UTF8_STRING" {
                    Some(text.as_bytes().to_vec())
                } else {
                    None
                }
            }
            SourceContent::Files { paths, cut, .. } => {
                if mime == crate::clipboard::GNOME_COPIED_FILES {
                    Some(crate::clipboard::encode_gnome_copied_files(paths, *cut).into_bytes())
                } else if mime == crate::clipboard::CRABBY_CLIP_TARGET {
                    Some(crate::clipboard::encode_marker(paths, *cut).into_bytes())
                } else if mime == "text/uri-list" {
                    Some(dnd::encode_uri_list(paths).into_bytes())
                } else if TEXT_MIMES.contains(&mime) {
                    Some(
                        paths
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into_bytes(),
                    )
                } else {
                    None
                }
            }
        }
    }
}

struct SourceState {
    id: u32,
    content: SourceContent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadKind {
    Text,
    Image,
    Drop,
}

struct PendingRead {
    fd: RawFd,
    buf: Vec<u8>,
    kind: ReadKind,
    /// Drop position, for ReadKind::Drop.
    pos: (i32, i32),
    /// Offer to finish+destroy after a drop read completes.
    finish_offer: Option<u32>,
    /// Negotiated drop action (ReadKind::Drop only).
    action: Option<dnd::DropAction>,
}

/// One live `zwlr_layer_surface_v1` on its own `wl_surface`,
/// created by [`WaylandWindow::create_layer_surface`], with its
/// own shm buffer pool and per-surface scale state (a panel on
/// a 125% output must not inherit the toplevel's 150%).
struct LiveLayerSurface {
    wl_surface: u32,
    config: LayerSurfaceConfig,
    lifecycle: LayerLifecycle,
    buffers: Vec<ShmBuffer>,
    pending_frame: Option<(Vec<u32>, u32, u32)>,
    viewport: Option<u32>,
    fractional_scale: Option<u32>,
    fractional_120: Option<u32>,
    preferred_buffer_scale: Option<i32>,
    entered_outputs: HashSet<u32>,
    last_viewport_dest: Option<(u32, u32)>,
    last_buffer_scale: i32,
    pointer_pos: (i32, i32),
}

pub struct WaylandWindow {
    stream: UnixStream,
    inbuf: Vec<u8>,
    fds: VecDeque<RawFd>,
    ids: IdAllocator,
    registry: u32,
    compositor: u32,
    compositor_version: u32,
    shm: u32,
    seat: Option<u32>,
    pointer: Option<u32>,
    keyboard: Option<u32>,
    wm_base: u32,
    surface: u32,
    xdg_surface: u32,
    toplevel: u32,
    width: u32,
    height: u32,
    pending_size: Option<(u32, u32)>,
    configured: bool,
    shm_format: u32,
    buffers: Vec<ShmBuffer>,
    pending_frame: Option<(Vec<u32>, u32, u32)>,
    queue: VecDeque<Event>,
    modifiers: Modifiers,
    caps_lock: bool,
    keymap: Keymap,
    pointer_pos: (i32, i32),
    repeat_rate: i32,
    repeat_delay: i32,
    repeat_key: Option<(Key, Instant)>,
    closed: bool,
    close_queued: bool,
    // Data device (clipboard / drag-and-drop / primary selection).
    data_device_manager: Option<u32>,
    data_device_version: u32,
    data_device: Option<u32>,
    primary_manager: Option<u32>,
    primary_device: Option<u32>,
    offers: HashMap<u32, OfferState>,
    selection_offer: Option<u32>,
    primary_offer: Option<u32>,
    drag_offer: Option<u32>,
    drag_pos: (i32, i32),
    selection_source: Option<SourceState>,
    primary_source: Option<SourceState>,
    drag_source: Option<SourceState>,
    /// Model of the outgoing drag (target/action/send/verdict),
    /// parallel to `drag_source`; see `dnd::WaylandDragSource`.
    drag_state: Option<dnd::WaylandDragSource>,
    /// wl_data_offer.finish held until the app confirms the
    /// drop plan (offer id, queued at); reporting finish on a
    /// Move makes the source delete the originals.
    pending_drop_finish: Option<(u32, Instant)>,
    pending_reads: Vec<PendingRead>,
    /// Last input serial (button/key/enter), required by set_selection
    /// and start_drag.
    last_serial: u32,
    last_button_serial: u32,
    // HiDPI: outputs, fractional scale, viewporter.
    outputs: HashMap<u32, i32>, // wl_output id -> integer scale
    entered_outputs: HashSet<u32>,
    preferred_buffer_scale: Option<i32>,
    fractional_manager: Option<u32>,
    fractional_scale: Option<u32>,
    fractional_120: Option<u32>,
    viewporter: Option<u32>,
    viewport: Option<u32>,
    scale: ScaleFactor,
    last_buffer_scale: i32,
    last_viewport_dest: Option<(u32, u32)>,
    // IME: text-input-v3 + dead-key compose fallback.
    text_input_manager: Option<u32>,
    text_input: Option<u32>,
    ti_state: TextInputV3State,
    ti_enabled: bool,
    ti_rect: Option<(f32, f32, f32, f32)>,
    compose: ComposeState,
    // Layer-shell (shell surfaces): bound when advertised,
    // absence is a fallback signal (e.g. GNOME/Mutter), never fatal.
    layer_shell: Option<u32>,
    layer_shell_version: u32,
    layer_surfaces: HashMap<u32, LiveLayerSurface>,
    layer_queue: VecDeque<LayerSurfaceEvent>,
    /// `wl_surface` the pointer / keyboard currently entered;
    /// motion/button/key streams carry no surface, so routing
    /// remembers the enter target.
    pointer_surface: Option<u32>,
    keyboard_surface: Option<u32>,
    /// Layer surface key-repeat synthesis belongs to, if any.
    repeat_layer: Option<u32>,
}

impl WaylandWindow {
    pub fn new(config: &WindowConfig) -> Result<Self, PlatformError> {
        let path = socket_path()?;
        let stream = UnixStream::connect(&path).map_err(|e| {
            PlatformError::NoDisplay(format!(
                "cannot connect to Wayland compositor at {}: {e}",
                path.display()
            ))
        })?;
        Self::from_stream(stream, config)
    }

    /// Handshake + window creation over an already-connected socket.
    /// Split from [`Self::new`] so tests can drive a mock compositor
    /// over a socketpair.
    pub fn from_stream(stream: UnixStream, config: &WindowConfig) -> Result<Self, PlatformError> {
        let mut ids = IdAllocator::new();
        let registry = ids.alloc();
        let callback = ids.alloc();

        let mut win = WaylandWindow {
            stream,
            inbuf: Vec::new(),
            fds: VecDeque::new(),
            ids,
            registry,
            compositor: 0,
            compositor_version: 0,
            shm: 0,
            seat: None,
            pointer: None,
            keyboard: None,
            wm_base: 0,
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            width: config.width.max(1),
            height: config.height.max(1),
            pending_size: None,
            configured: false,
            shm_format: SHM_FORMAT_ARGB8888,
            buffers: Vec::new(),
            pending_frame: None,
            queue: VecDeque::new(),
            modifiers: Modifiers::NONE,
            caps_lock: false,
            keymap: Keymap::default(),
            pointer_pos: (0, 0),
            repeat_rate: 0,
            repeat_delay: 0,
            repeat_key: None,
            closed: false,
            close_queued: false,
            data_device_manager: None,
            data_device_version: 0,
            data_device: None,
            primary_manager: None,
            primary_device: None,
            offers: HashMap::new(),
            selection_offer: None,
            primary_offer: None,
            drag_offer: None,
            drag_pos: (0, 0),
            selection_source: None,
            primary_source: None,
            drag_source: None,
            drag_state: None,
            pending_drop_finish: None,
            pending_reads: Vec::new(),
            last_serial: 0,
            last_button_serial: 0,
            outputs: HashMap::new(),
            entered_outputs: HashSet::new(),
            preferred_buffer_scale: None,
            fractional_manager: None,
            fractional_scale: None,
            fractional_120: None,
            viewporter: None,
            viewport: None,
            scale: foundation::env_scale_override().unwrap_or(ScaleFactor::ONE),
            last_buffer_scale: 1,
            last_viewport_dest: None,
            text_input_manager: None,
            text_input: None,
            ti_state: TextInputV3State::new(),
            ti_enabled: false,
            ti_rect: None,
            compose: ComposeState::default(),
            layer_shell: None,
            layer_shell_version: 0,
            layer_surfaces: HashMap::new(),
            layer_queue: VecDeque::new(),
            pointer_surface: None,
            keyboard_surface: None,
            repeat_layer: None,
        };

        // Registry handshake: get_registry + sync, collect globals until
        // the callback fires.
        win.send(&encode_get_registry(registry))?;
        win.send(&encode_sync(callback))?;
        let globals = win.collect_globals(callback)?;
        win.ids.release(callback);

        let find = |iface: &str| globals.iter().find(|g| g.interface == iface);
        let compositor = find("wl_compositor").ok_or_else(|| {
            PlatformError::NoDisplay("compositor does not advertise wl_compositor".into())
        })?;
        let shm = find("wl_shm").ok_or_else(|| {
            PlatformError::NoDisplay("compositor does not advertise wl_shm".into())
        })?;
        let wm_base = find("xdg_wm_base").ok_or_else(|| {
            PlatformError::NoDisplay("compositor does not advertise xdg_wm_base".into())
        })?;

        win.compositor_version = compositor.version.min(6);
        win.compositor = win.bind(compositor, win.compositor_version)?;
        win.shm = win.bind(shm, 1)?;
        let wm_version = wm_base.version.min(5);
        win.wm_base = win.bind(wm_base, wm_version)?;
        if let Some(seat) = find("wl_seat") {
            let version = seat.version.min(5);
            win.seat = Some(win.bind(seat, version)?);
        }
        if let Some(ddm) = find("wl_data_device_manager") {
            win.data_device_version = ddm.version.min(3);
            win.data_device_manager = Some(win.bind(ddm, win.data_device_version)?);
        }
        if let Some(psm) = find("zwp_primary_selection_device_manager_v1") {
            win.primary_manager = Some(win.bind(psm, 1)?);
        }
        // Every wl_output (one per monitor) for integer scales.
        for global in globals.iter().filter(|g| g.interface == "wl_output") {
            let version = global.version.min(4);
            let id = win.bind(global, version)?;
            win.outputs.insert(id, 1);
        }
        if let Some(fsm) = find("wp_fractional_scale_manager_v1") {
            win.fractional_manager = Some(win.bind(fsm, 1)?);
        }
        if let Some(vp) = find("wp_viewporter") {
            win.viewporter = Some(win.bind(vp, 1)?);
        }
        if let Some(tim) = find("zwp_text_input_manager_v3") {
            win.text_input_manager = Some(win.bind(tim, 1)?);
        }
        // Layer-shell for shell surfaces (taskbar/notifications/
        // launcher/greeter). Cap at the version the codec
        // understands; a compositor not advertising it (GNOME)
        // leaves this None and callers fall back honestly.
        if let Some(ls) = find(layer_shell::INTERFACE) {
            if ls.version >= 1 {
                win.layer_shell_version = ls.version.min(layer_shell::MAX_VERSION);
                win.layer_shell = Some(win.bind(ls, win.layer_shell_version)?);
            }
        }
        // Data devices are per-seat.
        if let (Some(manager), Some(seat)) = (win.data_device_manager, win.seat) {
            let id = win.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(seat);
            win.send(&Message::new(manager, op::DDM_GET_DATA_DEVICE, w.finish()))?;
            win.data_device = Some(id);
        }
        if let (Some(manager), Some(seat)) = (win.primary_manager, win.seat) {
            let id = win.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(seat);
            win.send(&Message::new(manager, op::PSM_GET_DEVICE, w.finish()))?;
            win.primary_device = Some(id);
        }

        // Surface + xdg toplevel.
        win.surface = win.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(win.surface);
        win.send(&Message::new(
            win.compositor,
            op::COMPOSITOR_CREATE_SURFACE,
            w.finish(),
        ))?;

        if let Some(manager) = win.fractional_manager {
            let id = win.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(win.surface);
            win.send(&Message::new(
                manager,
                op::FRACTIONAL_MANAGER_GET_FRACTIONAL_SCALE,
                w.finish(),
            ))?;
            win.fractional_scale = Some(id);
        }
        if let Some(viewporter) = win.viewporter {
            let id = win.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(win.surface);
            win.send(&Message::new(
                viewporter,
                op::VIEWPORTER_GET_VIEWPORT,
                w.finish(),
            ))?;
            win.viewport = Some(id);
        }
        if let (Some(manager), Some(seat)) = (win.text_input_manager, win.seat) {
            let id = win.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(seat);
            win.send(&Message::new(
                manager,
                op::TEXT_INPUT_MANAGER_GET_TEXT_INPUT,
                w.finish(),
            ))?;
            win.text_input = Some(id);
        }

        win.xdg_surface = win.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(win.xdg_surface);
        w.object(win.surface);
        win.send(&Message::new(
            win.wm_base,
            op::WM_BASE_GET_XDG_SURFACE,
            w.finish(),
        ))?;

        win.toplevel = win.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(win.toplevel);
        win.send(&Message::new(
            win.xdg_surface,
            op::XDG_SURFACE_GET_TOPLEVEL,
            w.finish(),
        ))?;

        win.set_title(&config.title);
        let mut w = ArgWriter::new();
        w.string(Some("crabbyfiles"));
        win.send(&Message::new(
            win.toplevel,
            op::TOPLEVEL_SET_APP_ID,
            w.finish(),
        ))
        .ok();
        // Initial commit with no buffer: compositor replies with configure.
        win.send(&Message::new(win.surface, op::SURFACE_COMMIT, Vec::new()))?;

        // Wait for the first configure so size() is meaningful and the
        // first present() can attach immediately. Input/seat events that
        // arrive meanwhile are queued, not dropped.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !win.configured {
            if win.closed {
                return Err(PlatformError::NoDisplay(
                    "compositor closed the connection during setup".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(PlatformError::NoDisplay(
                    "timed out waiting for xdg_surface.configure".into(),
                ));
            }
            win.pump(Duration::from_millis(100))?;
        }
        Ok(win)
    }

    fn bind(&mut self, global: &Global, version: u32) -> Result<u32, PlatformError> {
        let id = self.ids.alloc();
        self.send(&encode_bind(
            self.registry,
            global.name,
            &global.interface,
            version,
            id,
        ))?;
        Ok(id)
    }

    /// Bound `zwlr_layer_shell_v1` version, or `None` when the
    /// compositor does not advertise layer-shell (e.g.
    /// GNOME/Mutter): shell surfaces must fall back to
    /// `xdg_toplevel` and say so, never pretend to be layers.
    pub fn layer_shell_version(&self) -> Option<u32> {
        self.layer_shell.map(|_| self.layer_shell_version)
    }

    /// Human-readable layer-shell status for shell settings.
    pub fn layer_shell_status(&self) -> String {
        match self.layer_shell_version() {
            Some(v) => format!(
                "layer-shell available (zwlr_layer_shell_v1 v{v}); \
                 buffer presentation + input routing wired, \
                 shell taskbar driving is opt-in \
                 (CRABBY_SHELL_LAYER_TASKBAR=1)"
            ),
            None => "layer-shell unavailable on this compositor \
                     (GNOME?); shell surfaces fall back to ordinary windows"
                .to_string(),
        }
    }

    /// Create a real layer surface on a fresh `wl_surface`:
    /// per-surface fractional-scale/viewport objects when those
    /// globals exist, `get_layer_surface`, the ordered configure
    /// requests, then the initial commit (no buffer — the
    /// compositor replies with `configure`, which dispatch acks
    /// and queues as a layer `Resize` event). Returns the
    /// `zwlr_layer_surface_v1` object id for
    /// [`Self::present_layer_surface`] / layer events.
    pub fn create_layer_surface(
        &mut self,
        config: LayerSurfaceConfig,
    ) -> Result<u32, PlatformError> {
        self.create_layer_surface_on_output(config, None)
    }

    /// Like [`Self::create_layer_surface`], but pinned to one
    /// bound `wl_output` (`None` = compositor chooses, usually
    /// the most recently interacted output). An output id we
    /// never bound is an error, not a silent compositor choice:
    /// a panel landing on the wrong monitor must be visible.
    pub fn create_layer_surface_on_output(
        &mut self,
        config: LayerSurfaceConfig,
        output: Option<u32>,
    ) -> Result<u32, PlatformError> {
        let shell = self.layer_shell.ok_or_else(|| {
            PlatformError::NoDisplay("compositor does not advertise zwlr_layer_shell_v1".into())
        })?;
        config
            .validate(self.layer_shell_version)
            .map_err(PlatformError::NoDisplay)?;
        if let Some(output) = output {
            if !self.outputs.contains_key(&output) {
                return Err(PlatformError::NoDisplay(format!(
                    "unknown wl_output {output} for layer surface"
                )));
            }
        }
        let wl_surface = self.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(wl_surface);
        self.send(&Message::new(
            self.compositor,
            op::COMPOSITOR_CREATE_SURFACE,
            w.finish(),
        ))?;
        // Per-surface scale objects, mirroring the toplevel:
        // fractional preferred scale + viewport destination give
        // true fractional scaling for this surface alone.
        let mut fractional_scale = None;
        if let Some(manager) = self.fractional_manager {
            let id = self.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(wl_surface);
            self.send(&Message::new(
                manager,
                op::FRACTIONAL_MANAGER_GET_FRACTIONAL_SCALE,
                w.finish(),
            ))?;
            fractional_scale = Some(id);
        }
        let mut viewport = None;
        if let Some(viewporter) = self.viewporter {
            let id = self.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            w.object(wl_surface);
            self.send(&Message::new(
                viewporter,
                op::VIEWPORTER_GET_VIEWPORT,
                w.finish(),
            ))?;
            viewport = Some(id);
        }
        let layer_surface = self.ids.alloc();
        self.send(&layer_shell::encode_get_layer_surface(
            shell,
            layer_surface,
            wl_surface,
            output,
            config.layer,
            &config.namespace,
        ))?;
        for req in layer_shell::encode_configure_requests(layer_surface, &config) {
            self.send(&req)?;
        }
        self.send(&Message::new(wl_surface, op::SURFACE_COMMIT, Vec::new()))?;
        self.layer_surfaces.insert(
            layer_surface,
            LiveLayerSurface {
                wl_surface,
                config,
                lifecycle: LayerLifecycle::default(),
                buffers: Vec::new(),
                pending_frame: None,
                viewport,
                fractional_scale,
                fractional_120: None,
                preferred_buffer_scale: None,
                entered_outputs: HashSet::new(),
                last_viewport_dest: None,
                last_buffer_scale: 1,
                pointer_pos: (0, 0),
            },
        );
        Ok(layer_surface)
    }

    /// Reconfigure a live layer surface in place (taskbar
    /// height / anchor / exclusive-zone / margin / keyboard /
    /// layer change): validates like creation, refuses a
    /// namespace change (immutable in the protocol — destroy
    /// and recreate instead), sends the ordered configure
    /// requests plus `set_layer` when the layer actually
    /// changed (version-gated; changing it on v1 errors rather
    /// than protocol-erroring), then commits with no buffer
    /// change. The compositor answers with a fresh configure,
    /// acked by dispatch and queued as a layer `Resize`.
    pub fn reconfigure_layer_surface(
        &mut self,
        layer_surface: u32,
        config: LayerSurfaceConfig,
    ) -> Result<(), String> {
        if self.closed {
            return Err("wayland connection is closed".into());
        }
        let (wl_surface, old_layer, old_namespace, closed) = {
            let surface = self
                .layer_surfaces
                .get(&layer_surface)
                .ok_or_else(|| format!("unknown layer surface {layer_surface}"))?;
            (
                surface.wl_surface,
                surface.config.layer,
                surface.config.namespace.clone(),
                surface.lifecycle.is_closed(),
            )
        };
        if closed {
            return Err("layer surface is closed; destroy it".into());
        }
        if config.namespace != old_namespace {
            return Err(format!(
                "layer surface namespace is immutable ({old_namespace:?} -> {:?}); destroy and recreate",
                config.namespace
            ));
        }
        config.validate(self.layer_shell_version)?;
        let set_layer = if config.layer != old_layer {
            Some(layer_shell::encode_set_layer(
                layer_surface,
                config.layer,
                self.layer_shell_version,
            )?)
        } else {
            None
        };
        for req in layer_shell::encode_configure_requests(layer_surface, &config) {
            self.send_best_effort(&req);
        }
        if let Some(msg) = set_layer {
            self.send_best_effort(&msg);
        }
        self.send_best_effort(&Message::new(wl_surface, op::SURFACE_COMMIT, Vec::new()));
        if let Some(surface) = self.layer_surfaces.get_mut(&layer_surface) {
            surface.config = config;
        }
        Ok(())
    }

    /// Known scale for one layer surface in 120ths: its own
    /// fractional preferred scale, else its preferred integer
    /// buffer scale, else the max entered-output integer scale.
    fn layer_scale_120(&self, surface: &LiveLayerSurface) -> Option<u32> {
        if let Some(n) = surface.fractional_120 {
            return Some(n);
        }
        if let Some(scale) = surface.preferred_buffer_scale {
            return Some((scale.max(1) as u32) * 120);
        }
        surface
            .entered_outputs
            .iter()
            .filter_map(|id| self.outputs.get(id))
            .copied()
            .max()
            .map(|scale| (scale.max(1) as u32) * 120)
    }

    /// Per-surface scale factor (e.g. 1.25), once the compositor
    /// has told us one; `None` before that / unknown surface.
    /// Callers render layer frames at
    /// `configured logical size * this factor` device pixels.
    pub fn layer_surface_scale(&self, layer_surface: u32) -> Option<f32> {
        let surface = self.layer_surfaces.get(&layer_surface)?;
        self.layer_scale_120(surface).map(|n| n as f32 / 120.0)
    }

    /// Present a device-pixel framebuffer (`width`x`height`,
    /// ARGB8888 words like [`Window::present`]) to a layer
    /// surface: plan scale handling via
    /// [`layer_shell::plan_presentation`], copy into the
    /// surface's own shm pool, set viewport destination /
    /// buffer scale as needed, attach + damage + commit.
    ///
    /// A frame offered before the first configure, or while
    /// every buffer is compositor-busy, is stored and presented
    /// automatically on configure-ack / buffer release
    /// (deferred outcomes say so). A frame whose size does not
    /// match the configured logical size at the surface's known
    /// scale is an error naming the expected size — never a
    /// silently stretched panel.
    pub fn present_layer_surface(
        &mut self,
        layer_surface: u32,
        framebuffer: &[u32],
        width: u32,
        height: u32,
    ) -> Result<LayerPresentOutcome, String> {
        if width == 0 || height == 0 {
            return Err("framebuffer size is 0".into());
        }
        let pixels = crate::framebuffer_pixels(width, height, framebuffer.len())
            .ok_or("framebuffer size implausible or shorter than width*height")?;
        if self.closed {
            return Err("wayland connection is closed".into());
        }
        let (wl_surface, logical, scale_120, viewport, may_commit) = {
            let surface = self
                .layer_surfaces
                .get(&layer_surface)
                .ok_or_else(|| format!("unknown layer surface {layer_surface}"))?;
            if surface.lifecycle.is_closed() {
                return Err("layer surface is closed; destroy it".into());
            }
            (
                surface.wl_surface,
                surface.lifecycle.configured_size(),
                self.layer_scale_120(surface),
                surface.viewport,
                surface.lifecycle.may_commit_buffer(),
            )
        };
        let Some(logical) = logical else {
            if let Some(surface) = self.layer_surfaces.get_mut(&layer_surface) {
                surface.pending_frame = Some((framebuffer[..pixels].to_vec(), width, height));
            }
            return Ok(LayerPresentOutcome::DeferredAwaitingConfigure);
        };
        if may_commit.is_err() {
            // Configure arrived but its ack has not been sent yet
            // (dispatch acks immediately, so this is defensive).
            if let Some(surface) = self.layer_surfaces.get_mut(&layer_surface) {
                surface.pending_frame = Some((framebuffer[..pixels].to_vec(), width, height));
            }
            return Ok(LayerPresentOutcome::DeferredAwaitingConfigure);
        }
        let plan = plan_presentation(
            logical,
            (width, height),
            scale_120,
            viewport.is_some(),
            self.compositor_version,
        )?;
        if plan.buffer_scale != 1 && self.compositor_version < 3 {
            return Err("integer buffer scale needs wl_compositor v3+ (set_buffer_scale)".into());
        }
        // Pick a free buffer of the right size from this
        // surface's pool, else create one (up to 4), else defer
        // until release — same discipline as the toplevel, but
        // pools never mix, so a busy panel cannot starve or
        // steal the explorer's buffers.
        let mut wrong_size: Vec<ShmBuffer> = Vec::new();
        let mut index = {
            let surface = self.layer_surfaces.get_mut(&layer_surface).unwrap();
            match surface
                .buffers
                .iter()
                .position(|b| !b.busy && b.width == width && b.height == height)
            {
                Some(i) => Some(i),
                None => {
                    let mut i = 0;
                    while i < surface.buffers.len() {
                        if !surface.buffers[i].busy
                            && (surface.buffers[i].width != width
                                || surface.buffers[i].height != height)
                        {
                            wrong_size.push(surface.buffers.remove(i));
                        } else {
                            i += 1;
                        }
                    }
                    None
                }
            }
        };
        for buf in wrong_size {
            self.destroy_shm_buffer(buf);
        }
        if index.is_none() {
            let pool_len = self
                .layer_surfaces
                .get(&layer_surface)
                .map(|s| s.buffers.len())
                .unwrap_or(0);
            if pool_len >= 4 {
                if let Some(surface) = self.layer_surfaces.get_mut(&layer_surface) {
                    surface.pending_frame = Some((framebuffer[..pixels].to_vec(), width, height));
                }
                return Ok(LayerPresentOutcome::DeferredBuffersBusy);
            }
            match self.create_shm_buffer(width, height) {
                Some(buf) => {
                    let surface = self.layer_surfaces.get_mut(&layer_surface).unwrap();
                    surface.buffers.push(buf);
                    index = Some(surface.buffers.len() - 1);
                }
                None => return Err("could not create wl_shm buffer for layer surface".into()),
            }
        }
        let index = index.unwrap();
        let buffer_id = {
            let surface = self.layer_surfaces.get_mut(&layer_surface).unwrap();
            let buf = &mut surface.buffers[index];
            unsafe {
                ptr::copy_nonoverlapping(framebuffer.as_ptr() as *const u8, buf.ptr, pixels * 4);
            }
            buf.busy = true;
            surface.pending_frame = None;
            buf.id
        };
        // Double-buffered scale state, applied by the commit.
        if let (Some(viewport), Some(dest)) = (viewport, plan.viewport_destination) {
            let changed = {
                let surface = self.layer_surfaces.get_mut(&layer_surface).unwrap();
                if surface.last_viewport_dest != Some(dest) {
                    surface.last_viewport_dest = Some(dest);
                    true
                } else {
                    false
                }
            };
            if changed {
                let mut w = ArgWriter::new();
                w.int(dest.0 as i32);
                w.int(dest.1 as i32);
                self.send_best_effort(&Message::new(
                    viewport,
                    op::VIEWPORT_SET_DESTINATION,
                    w.finish(),
                ));
            }
        }
        if self.compositor_version >= 3 {
            let changed = {
                let surface = self.layer_surfaces.get_mut(&layer_surface).unwrap();
                if surface.last_buffer_scale != plan.buffer_scale {
                    surface.last_buffer_scale = plan.buffer_scale;
                    true
                } else {
                    false
                }
            };
            if changed {
                let mut w = ArgWriter::new();
                w.int(plan.buffer_scale);
                self.send_best_effort(&Message::new(
                    wl_surface,
                    op::SURFACE_SET_BUFFER_SCALE,
                    w.finish(),
                ));
            }
        }
        let mut w = ArgWriter::new();
        w.object(buffer_id);
        w.int(0);
        w.int(0);
        self.send_best_effort(&Message::new(wl_surface, op::SURFACE_ATTACH, w.finish()));
        // Full damage: buffers rotate and may hold an older
        // frame. damage_buffer is in device pixels, surface
        // damage in logical coordinates.
        let (dw, dh) = if plan.damage_buffer {
            plan.device
        } else {
            plan.logical
        };
        let mut w = ArgWriter::new();
        w.int(0);
        w.int(0);
        w.int(dw as i32);
        w.int(dh as i32);
        let damage_op = if plan.damage_buffer {
            op::SURFACE_DAMAGE_BUFFER
        } else {
            op::SURFACE_DAMAGE
        };
        self.send_best_effort(&Message::new(wl_surface, damage_op, w.finish()));
        self.send_best_effort(&Message::new(wl_surface, op::SURFACE_COMMIT, Vec::new()));
        Ok(LayerPresentOutcome::Presented)
    }

    /// Set (or clear, with `None` = whole surface) the input
    /// region of a layer surface in logical coordinates:
    /// `Some(&[])` makes it click-through (wallpaper), a rect
    /// list limits hits to e.g. the visible banner card.
    /// Applied with a commit (no buffer change).
    pub fn set_layer_input_region(
        &mut self,
        layer_surface: u32,
        rects: Option<&[(i32, i32, i32, i32)]>,
    ) -> Result<(), String> {
        let wl_surface = self
            .layer_surfaces
            .get(&layer_surface)
            .map(|s| s.wl_surface)
            .ok_or_else(|| format!("unknown layer surface {layer_surface}"))?;
        if let Some(rects) = rects {
            if rects.len() > 256 || rects.iter().any(|r| r.2 <= 0 || r.3 <= 0) {
                return Err("input region rects must be <=256 with positive size".into());
            }
        }
        let region = match rects {
            None => 0,
            Some(rects) => {
                let region = self.ids.alloc();
                let mut w = ArgWriter::new();
                w.new_id(region);
                self.send_best_effort(&Message::new(
                    self.compositor,
                    op::COMPOSITOR_CREATE_REGION,
                    w.finish(),
                ));
                for &(x, y, width, height) in rects {
                    let mut w = ArgWriter::new();
                    w.int(x);
                    w.int(y);
                    w.int(width);
                    w.int(height);
                    self.send_best_effort(&Message::new(region, op::REGION_ADD, w.finish()));
                }
                region
            }
        };
        let mut w = ArgWriter::new();
        w.object(region);
        self.send_best_effort(&Message::new(
            wl_surface,
            op::SURFACE_SET_INPUT_REGION,
            w.finish(),
        ));
        self.send_best_effort(&Message::new(wl_surface, op::SURFACE_COMMIT, Vec::new()));
        if region != 0 {
            // The compositor copies the region on
            // set_input_region; the object can go.
            self.send_best_effort(&Message::new(region, op::REGION_DESTROY, Vec::new()));
        }
        Ok(())
    }

    /// Drain one queued layer event without waiting.
    pub fn next_layer_event(&mut self) -> Option<LayerSurfaceEvent> {
        self.layer_queue.pop_front()
    }

    /// Wait up to `timeout` for a layer event, pumping the
    /// connection (toplevel events queue as usual meanwhile).
    pub fn poll_layer_event(&mut self, timeout: Duration) -> Option<LayerSurfaceEvent> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = self.layer_queue.pop_front() {
                return Some(event);
            }
            if self.closed || Instant::now() >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = self.pump(remaining);
            self.synthesize_repeat();
        }
    }

    /// (wl_surface, layer_surface) pairs for input routing.
    fn layer_pairs(&self) -> Vec<(u32, u32)> {
        self.layer_surfaces
            .iter()
            .map(|(id, s)| (s.wl_surface, *id))
            .collect()
    }

    fn route_surface(&self, wl_surface: u32) -> InputRoute {
        route_input_surface(wl_surface, self.surface, &self.layer_pairs())
    }

    /// Queue an input event where it belongs; input for a
    /// surface we no longer own is dropped, never misrouted.
    fn push_routed(&mut self, route: InputRoute, event: Event) {
        match route {
            InputRoute::Toplevel => {
                crate::push_bounded(&mut self.queue, event);
            }
            InputRoute::Layer(layer_surface) => self.queue_layer(layer_surface, event),
            InputRoute::Unknown => {}
        }
    }

    fn pointer_route(&self) -> InputRoute {
        // Protocol guarantees enter before motion/button; the
        // None case only covers a compositor that skipped it,
        // where the toplevel is the historical target.
        match self.pointer_surface {
            Some(surface) => self.route_surface(surface),
            None => InputRoute::Toplevel,
        }
    }

    fn keyboard_route(&self) -> InputRoute {
        match self.keyboard_surface {
            Some(surface) => self.route_surface(surface),
            None => InputRoute::Toplevel,
        }
    }

    pub fn layer_surface_state(&self, layer_surface: u32) -> Option<LayerState> {
        self.layer_surfaces
            .get(&layer_surface)
            .map(|s| s.lifecycle.state)
    }

    pub fn layer_surface_config(&self, layer_surface: u32) -> Option<&LayerSurfaceConfig> {
        self.layer_surfaces.get(&layer_surface).map(|s| &s.config)
    }

    /// Destroy a layer surface, its buffer pool, viewport /
    /// fractional-scale objects and its `wl_surface`. Ids are
    /// not released locally: the compositor's `delete_id` does
    /// that. Input targets pointing at it are cleared so a
    /// late motion/key stream cannot route to a dead surface.
    pub fn destroy_layer_surface(&mut self, layer_surface: u32) -> bool {
        let Some(mut surface) = self.layer_surfaces.remove(&layer_surface) else {
            return false;
        };
        if self.pointer_surface == Some(surface.wl_surface) {
            self.pointer_surface = None;
        }
        if self.keyboard_surface == Some(surface.wl_surface) {
            self.keyboard_surface = None;
            if self.repeat_layer == Some(layer_surface) {
                self.repeat_key = None;
                self.repeat_layer = None;
            }
        }
        for buf in surface.buffers.drain(..) {
            self.destroy_shm_buffer(buf);
        }
        if !self.closed {
            if let Some(viewport) = surface.viewport {
                self.send_best_effort(&Message::new(viewport, op::VIEWPORT_DESTROY, Vec::new()));
            }
            if let Some(fractional) = surface.fractional_scale {
                self.send_best_effort(&Message::new(
                    fractional,
                    op::FRACTIONAL_SCALE_DESTROY,
                    Vec::new(),
                ));
            }
            self.send_best_effort(&layer_shell::encode_destroy_surface(layer_surface));
            self.send_best_effort(&Message::new(
                surface.wl_surface,
                op::SURFACE_DESTROY,
                Vec::new(),
            ));
        }
        true
    }

    fn collect_globals(&mut self, callback: u32) -> Result<Vec<Global>, PlatformError> {
        let mut globals = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            for msg in self.read_messages(Duration::from_millis(100))? {
                match decode_handshake_event(msg, self.registry, callback) {
                    HandshakeEvent::Global(g) => {
                        if globals.len() >= 1024
                            || g.interface.len() > 128
                            || g.interface
                                .chars()
                                .any(|c| c.is_control() || dnd::is_format_char(c))
                        {
                            return Err(PlatformError::NoDisplay(
                                "compositor advertised implausible globals".into(),
                            ));
                        }
                        globals.push(g)
                    }
                    HandshakeEvent::CallbackDone { .. } => return Ok(globals),
                    HandshakeEvent::DisplayError { message, .. } => {
                        let message: String = message
                            .chars()
                            .filter(|c| !c.is_control() && !dnd::is_format_char(*c))
                            .take(256)
                            .collect();
                        return Err(PlatformError::NoDisplay(format!(
                            "compositor protocol error: {message}"
                        )));
                    }
                    HandshakeEvent::DeleteId(id) => self.ids.release(id),
                    HandshakeEvent::GlobalRemove(_) => {}
                    HandshakeEvent::Other(_) => {}
                }
            }
            if self.closed {
                return Err(PlatformError::NoDisplay(
                    "compositor closed the connection during handshake".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(PlatformError::NoDisplay(
                    "timed out waiting for wl_registry globals".into(),
                ));
            }
        }
    }

    fn send(&mut self, msg: &Message) -> Result<(), PlatformError> {
        if !msg.is_wire_valid() {
            return Err(PlatformError::NoDisplay(
                "refusing to send unrepresentable wayland message".into(),
            ));
        }
        send_with_fd(&self.stream, &msg.to_bytes(), None)
            .map_err(|e| PlatformError::NoDisplay(format!("wayland write failed: {e}")))
    }

    fn send_best_effort(&mut self, msg: &Message) {
        if self.send(msg).is_err() {
            self.mark_closed();
        }
    }

    fn mark_closed(&mut self) {
        self.closed = true;
        if !self.close_queued {
            self.close_queued = true;
            crate::push_bounded(&mut self.queue, Event::Close);
        }
    }

    /// Read whatever is available (waiting up to `timeout` for the first
    /// chunk) and return complete messages.
    fn read_messages(&mut self, timeout: Duration) -> Result<Vec<Message>, PlatformError> {
        if !self.closed && poll_readable(&self.stream, timeout) {
            let mut buf = [0u8; 8192];
            loop {
                match recv_chunk(&self.stream, &mut buf) {
                    Ok((0, _)) => {
                        self.mark_closed();
                        break;
                    }
                    Ok((n, fds)) => {
                        self.inbuf.extend_from_slice(&buf[..n]);
                        // Bound buffered fds: close excess instead of
                        // leaking descriptors a hostile compositor
                        // floods us with.
                        for fd in fds {
                            if self.fds.len() < 64 {
                                self.fds.push_back(fd);
                            } else {
                                unsafe { close(fd) };
                            }
                        }
                        if n < buf.len() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(PlatformError::NoDisplay(format!(
                            "wayland read failed: {e}"
                        )))
                    }
                }
            }
        }
        // A malformed header (bad size / null sender) can never
        // become valid by waiting for more bytes: close instead
        // of buffering forever. Likewise cap the reassembly
        // buffer at a few max-size messages.
        if self.inbuf.len() >= crate::wayland::HEADER_LEN
            && crate::wayland::header_size(&self.inbuf).is_none()
        {
            self.mark_closed();
            return Err(PlatformError::NoDisplay(
                "malformed wayland message header from compositor".into(),
            ));
        }
        if self.inbuf.len() > 256 * 1024 {
            self.mark_closed();
            return Err(PlatformError::NoDisplay(
                "wayland reassembly buffer overflow".into(),
            ));
        }
        let mut out = Vec::new();
        while out.len() < 4096 {
            let Some((msg, consumed)) = decode_message(&self.inbuf) else {
                break;
            };
            self.inbuf.drain(..consumed);
            out.push(msg);
        }
        Ok(out)
    }

    /// Read and dispatch events, waiting up to `timeout`. Also wakes
    /// for selection/drag pipe reads completing.
    fn pump(&mut self, timeout: Duration) -> Result<(), PlatformError> {
        self.poll_any(timeout);
        for msg in self.read_messages(Duration::ZERO)? {
            self.dispatch(msg);
        }
        self.service_pending_reads();
        Ok(())
    }

    fn poll_any(&self, timeout: Duration) {
        if self.closed && self.pending_reads.is_empty() {
            if !timeout.is_zero() {
                std::thread::sleep(timeout);
            }
            return;
        }
        let mut fds: Vec<PollFd> = Vec::with_capacity(1 + self.pending_reads.len());
        if !self.closed {
            fds.push(PollFd {
                fd: self.stream.as_raw_fd(),
                events: POLLIN as i16,
                revents: 0,
            });
        }
        for read in &self.pending_reads {
            fds.push(PollFd {
                fd: read.fd,
                events: POLLIN as i16,
                revents: 0,
            });
        }
        if fds.is_empty() {
            return;
        }
        let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
        unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, ms) };
    }

    fn queue_layer(&mut self, layer_surface: u32, event: Event) {
        if self.layer_queue.len() >= crate::MAX_QUEUED_EVENTS {
            // Drop oldest expendable (motion/resize/scale) first.
            if let Some(pos) = self.layer_queue.iter().position(|e| {
                matches!(
                    e.event,
                    Event::MouseMove { .. } | Event::Resize { .. } | Event::ScaleChanged { .. }
                )
            }) {
                self.layer_queue.remove(pos);
            } else if !matches!(event, Event::Close) {
                return;
            } else {
                self.layer_queue.pop_front();
            }
        }
        self.layer_queue.push_back(LayerSurfaceEvent {
            layer_surface,
            event,
        });
    }

    /// Tell a layer caller its scale (and logical size, when
    /// configured) so it re-renders at the right device size.
    fn notify_layer_scale(&mut self, layer_surface: u32) {
        let Some(surface) = self.layer_surfaces.get(&layer_surface) else {
            return;
        };
        let scale = self.layer_scale_120(surface).map(|n| n as f32 / 120.0);
        let size = surface.lifecycle.configured_size();
        if let Some(scale) = scale {
            self.queue_layer(layer_surface, Event::ScaleChanged { scale });
        }
        if let Some((width, height)) = size {
            self.queue_layer(layer_surface, Event::Resize { width, height });
        }
    }

    /// Present a layer's stored pending frame, if any. A size
    /// that no longer matches (configure/scale changed under
    /// it) is dropped; the queued Resize/ScaleChanged tells
    /// the caller to render a fresh frame.
    fn present_pending_layer(&mut self, layer_surface: u32) {
        let pending = self
            .layer_surfaces
            .get_mut(&layer_surface)
            .and_then(|s| s.pending_frame.take());
        if let Some((frame, width, height)) = pending {
            let _ = self.present_layer_surface(layer_surface, &frame, width, height);
        }
    }

    fn dispatch(&mut self, msg: Message) {
        // Handshake-phase objects can still report errors/delete_id.
        if msg.object_id == WL_DISPLAY_ID {
            match decode_handshake_event(msg, self.registry, 0) {
                HandshakeEvent::DeleteId(id) => self.ids.release(id),
                HandshakeEvent::DisplayError { .. } => self.mark_closed(),
                _ => {}
            }
            return;
        }
        // Layer surfaces: configure -> ack immediately (the ack
        // must precede the answering commit), queue Resize for
        // the caller, then present any frame deferred awaiting
        // configure. Closed -> queue Close; caller destroys.
        if self.layer_surfaces.contains_key(&msg.object_id) {
            if let Some(event) = layer_shell::decode_event(&msg, msg.object_id) {
                let ack = {
                    let surface = self.layer_surfaces.get_mut(&msg.object_id).unwrap();
                    surface.lifecycle.on_event(event);
                    surface.lifecycle.ack_due()
                };
                if let Some(serial) = ack {
                    self.send_best_effort(&layer_shell::encode_ack_configure(
                        msg.object_id,
                        serial,
                    ));
                    if let Some(surface) = self.layer_surfaces.get_mut(&msg.object_id) {
                        surface.lifecycle.mark_acked(serial);
                    }
                }
                match event {
                    layer_shell::LayerEvent::Configure { width, height, .. } => {
                        self.queue_layer(msg.object_id, Event::Resize { width, height });
                        self.present_pending_layer(msg.object_id);
                    }
                    layer_shell::LayerEvent::Closed => {
                        self.queue_layer(msg.object_id, Event::Close);
                    }
                }
            }
            return;
        }
        // A layer surface's own wl_surface: output enter/leave
        // and preferred buffer scale feed its per-surface scale.
        if let Some(layer_surface) = self
            .layer_surfaces
            .iter()
            .find(|(_, s)| s.wl_surface == msg.object_id)
            .map(|(id, _)| *id)
        {
            let mut r = ArgReader::new(&msg.payload);
            let changed = match msg.opcode {
                op::SURFACE_EVENT_ENTER => r
                    .object()
                    .map(|output| {
                        self.layer_surfaces
                            .get_mut(&layer_surface)
                            .unwrap()
                            .entered_outputs
                            .insert(output)
                    })
                    .unwrap_or(false),
                op::SURFACE_EVENT_LEAVE => r
                    .object()
                    .map(|output| {
                        self.layer_surfaces
                            .get_mut(&layer_surface)
                            .unwrap()
                            .entered_outputs
                            .remove(&output)
                    })
                    .unwrap_or(false),
                op::SURFACE_EVENT_PREFERRED_BUFFER_SCALE => r
                    .int()
                    .map(|scale| {
                        self.layer_surfaces
                            .get_mut(&layer_surface)
                            .unwrap()
                            .preferred_buffer_scale = Some(scale.max(1));
                        true
                    })
                    .unwrap_or(false),
                _ => false,
            };
            if changed {
                self.notify_layer_scale(layer_surface);
            }
            return;
        }
        // A layer surface's fractional-scale object.
        if msg.opcode == op::FRACTIONAL_SCALE_EVENT_PREFERRED_SCALE {
            if let Some(layer_surface) = self
                .layer_surfaces
                .iter()
                .find(|(_, s)| s.fractional_scale == Some(msg.object_id))
                .map(|(id, _)| *id)
            {
                let mut r = ArgReader::new(&msg.payload);
                if let Some(numerator) = r.uint() {
                    if numerator > 0 {
                        self.layer_surfaces
                            .get_mut(&layer_surface)
                            .unwrap()
                            .fractional_120 = Some(numerator);
                        self.notify_layer_scale(layer_surface);
                    }
                }
                return;
            }
        }
        // Buffer release: toplevel pool or a layer pool; a
        // released layer buffer unblocks its pending frame.
        if msg.opcode == op::BUFFER_EVENT_RELEASE {
            if let Some(buf) = self.buffers.iter_mut().find(|b| b.id == msg.object_id) {
                buf.busy = false;
                if self.configured {
                    if let Some((frame, fw, fh)) = self.pending_frame.take() {
                        self.present(&frame, fw, fh);
                    }
                }
                return;
            }
            let layer_surface = self
                .layer_surfaces
                .iter()
                .find(|(_, s)| s.buffers.iter().any(|b| b.id == msg.object_id))
                .map(|(id, _)| *id);
            if let Some(layer_surface) = layer_surface {
                if let Some(buf) = self
                    .layer_surfaces
                    .get_mut(&layer_surface)
                    .unwrap()
                    .buffers
                    .iter_mut()
                    .find(|b| b.id == msg.object_id)
                {
                    buf.busy = false;
                }
                self.present_pending_layer(layer_surface);
                return;
            }
        }
        let mut r = ArgReader::new(&msg.payload);
        match (msg.object_id, msg.opcode) {
            (id, op::WM_BASE_EVENT_PING) if id == self.wm_base => {
                if let Some(serial) = r.uint() {
                    let mut w = ArgWriter::new();
                    w.uint(serial);
                    self.send_best_effort(&Message::new(
                        self.wm_base,
                        op::WM_BASE_PONG,
                        w.finish(),
                    ));
                }
            }
            (id, op::SHM_EVENT_FORMAT) if id == self.shm => {
                if let Some(format) = r.uint() {
                    if format == SHM_FORMAT_ARGB8888 {
                        self.shm_format = SHM_FORMAT_ARGB8888;
                    }
                }
            }
            (id, op::SEAT_EVENT_CAPABILITIES) if Some(id) == self.seat => {
                if let Some(caps) = r.uint() {
                    self.update_seat_capabilities(caps);
                }
            }
            (id, op::TOPLEVEL_EVENT_CONFIGURE) if id == self.toplevel => {
                if let (Some(w), Some(h)) = (r.int(), r.int()) {
                    if w > 0 && h > 0 {
                        self.pending_size = Some((w as u32, h as u32));
                    }
                }
            }
            (id, op::TOPLEVEL_EVENT_CLOSE) if id == self.toplevel => {
                self.mark_closed();
            }
            (id, op::XDG_SURFACE_EVENT_CONFIGURE) if id == self.xdg_surface => {
                if let Some(serial) = r.uint() {
                    let mut w = ArgWriter::new();
                    w.uint(serial);
                    self.send_best_effort(&Message::new(
                        self.xdg_surface,
                        op::XDG_SURFACE_ACK_CONFIGURE,
                        w.finish(),
                    ));
                    if let Some((w, h)) = self.pending_size.take() {
                        if (w, h) != (self.width, self.height) {
                            self.width = w;
                            self.height = h;
                            crate::push_bounded(
                                &mut self.queue,
                                Event::Resize {
                                    width: w,
                                    height: h,
                                },
                            );
                        }
                    }
                    self.configured = true;
                    if let Some((frame, fw, fh)) = self.pending_frame.take() {
                        self.present(&frame, fw, fh);
                    }
                }
            }
            (id, op::SURFACE_EVENT_ENTER) if id == self.surface => {
                if let Some(output) = r.object() {
                    self.entered_outputs.insert(output);
                    self.update_scale();
                }
            }
            (id, op::SURFACE_EVENT_LEAVE) if id == self.surface => {
                if let Some(output) = r.object() {
                    self.entered_outputs.remove(&output);
                    self.update_scale();
                }
            }
            (id, op::SURFACE_EVENT_PREFERRED_BUFFER_SCALE) if id == self.surface => {
                if let Some(scale) = r.int() {
                    self.preferred_buffer_scale = Some(scale.max(1));
                    self.update_scale();
                }
            }
            (id, op::OUTPUT_EVENT_SCALE) if self.outputs.contains_key(&id) => {
                if let Some(scale) = r.int() {
                    self.outputs.insert(id, scale.max(1));
                    self.update_scale();
                }
            }
            (id, op::FRACTIONAL_SCALE_EVENT_PREFERRED_SCALE)
                if Some(id) == self.fractional_scale =>
            {
                if let Some(numerator) = r.uint() {
                    self.fractional_120 = Some(numerator);
                    self.update_scale();
                }
            }
            (id, _) if Some(id) == self.text_input => self.dispatch_text_input(msg.opcode, &mut r),
            (id, _) if Some(id) == self.data_device => {
                self.dispatch_data_device(msg.opcode, &mut r)
            }
            (id, _) if Some(id) == self.primary_device => {
                self.dispatch_primary_device(msg.opcode, &mut r)
            }
            (id, _) if self.offers.contains_key(&id) => self.dispatch_offer(id, msg.opcode, &mut r),
            (id, _) if self.is_source(id) => self.dispatch_source(id, msg.opcode, &mut r),
            (id, _) if Some(id) == self.pointer => self.dispatch_pointer(msg.opcode, &mut r),
            (id, _) if Some(id) == self.keyboard => self.dispatch_keyboard(msg.opcode, &mut r),
            _ => {}
        }
    }

    /// Recompute the effective scale from fractional-scale /
    /// preferred-buffer-scale / entered outputs (env override wins)
    /// and notify the app when it changes.
    fn update_scale(&mut self) {
        let scale = if let Some(env) = foundation::env_scale_override() {
            env
        } else if let (Some(numerator), Some(_)) = (self.fractional_120, self.viewport) {
            ScaleFactor::from_fractional_120(numerator)
        } else if let Some(preferred) = self.preferred_buffer_scale {
            ScaleFactor::from_integer(preferred)
        } else {
            let max_entered = self
                .entered_outputs
                .iter()
                .filter_map(|id| self.outputs.get(id))
                .copied()
                .max();
            match max_entered {
                Some(s) => ScaleFactor::from_integer(s),
                None => self.scale,
            }
        };
        if (scale.get() - self.scale.get()).abs() > 0.001 {
            self.scale = scale;
            crate::push_bounded(&mut self.queue, Event::ScaleChanged { scale: scale.get() });
            crate::push_bounded(
                &mut self.queue,
                Event::Resize {
                    width: self.width,
                    height: self.height,
                },
            );
        }
    }

    fn dispatch_text_input(&mut self, opcode: u16, r: &mut ArgReader) {
        match opcode {
            op::TEXT_INPUT_EVENT_ENTER => {
                // Text-input is wired for the toplevel only; an
                // enter for a layer surface must not activate IME
                // text into the explorer. Layer IME is a gap.
                if r.object() == Some(self.surface) {
                    self.ti_state.enter();
                }
            }
            op::TEXT_INPUT_EVENT_LEAVE => {
                let _surface = r.object();
                let update = self.ti_state.leave();
                if update.preedit.is_some() {
                    crate::push_bounded(&mut self.queue, Event::Preedit(None));
                }
            }
            op::TEXT_INPUT_EVENT_PREEDIT_STRING => {
                let text = r.string().unwrap_or(None);
                let begin = r.int().unwrap_or(-1);
                let end = r.int().unwrap_or(-1);
                self.ti_state.preedit_string(text, begin, end);
            }
            op::TEXT_INPUT_EVENT_COMMIT_STRING => {
                let text = r.string().unwrap_or(None);
                self.ti_state.commit_string(text);
            }
            op::TEXT_INPUT_EVENT_DELETE_SURROUNDING => {
                let before = r.uint().unwrap_or(0);
                let after = r.uint().unwrap_or(0);
                self.ti_state.delete_surrounding(before, after);
            }
            op::TEXT_INPUT_EVENT_DONE => {
                let serial = r.uint().unwrap_or(0);
                if let Some(update) = self.ti_state.done(serial) {
                    if update.delete_before > 0 || update.delete_after > 0 {
                        crate::push_bounded(
                            &mut self.queue,
                            Event::DeleteSurrounding {
                                before: update.delete_before,
                                after: update.delete_after,
                            },
                        );
                    }
                    if let Some(commit) = update.commit {
                        crate::push_bounded(&mut self.queue, Event::Text(commit));
                    }
                    if let Some(preedit) = update.preedit {
                        crate::push_bounded(&mut self.queue, Event::Preedit(preedit));
                    }
                }
            }
            _ => {}
        }
    }

    /// Send a text-input request + commit (serial bookkeeping in
    /// `ti_state`); no-op without text-input support.
    fn text_input_commit(&mut self) {
        if let Some(ti) = self.text_input {
            self.ti_state.note_commit_sent();
            self.send_best_effort(&Message::new(ti, op::TEXT_INPUT_COMMIT, Vec::new()));
        }
    }

    fn update_seat_capabilities(&mut self, caps: u32) {
        let seat = match self.seat {
            Some(s) => s,
            None => return,
        };
        if caps & SEAT_CAP_POINTER != 0 && self.pointer.is_none() {
            let id = self.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            self.send_best_effort(&Message::new(seat, op::SEAT_GET_POINTER, w.finish()));
            self.pointer = Some(id);
        } else if caps & SEAT_CAP_POINTER == 0 {
            if let Some(id) = self.pointer.take() {
                self.send_best_effort(&Message::new(id, op::POINTER_RELEASE, Vec::new()));
            }
        }
        if caps & SEAT_CAP_KEYBOARD != 0 && self.keyboard.is_none() {
            let id = self.ids.alloc();
            let mut w = ArgWriter::new();
            w.new_id(id);
            self.send_best_effort(&Message::new(seat, op::SEAT_GET_KEYBOARD, w.finish()));
            self.keyboard = Some(id);
        } else if caps & SEAT_CAP_KEYBOARD == 0 {
            if let Some(id) = self.keyboard.take() {
                self.send_best_effort(&Message::new(id, op::KEYBOARD_RELEASE, Vec::new()));
            }
        }
    }

    fn dispatch_pointer(&mut self, opcode: u16, r: &mut ArgReader) {
        match opcode {
            op::POINTER_EVENT_ENTER => {
                if let Some(serial) = r.uint() {
                    self.last_serial = serial;
                }
                let surface = r.object();
                self.pointer_surface = surface;
                if let (Some(x), Some(y)) = (r.fixed(), r.fixed()) {
                    let pos = (x.to_f64().round() as i32, y.to_f64().round() as i32);
                    self.pointer_pos = pos;
                    // Layer callers get the enter position as a
                    // move (hover state); toplevel behaviour is
                    // unchanged (no event on enter).
                    if let Some(surface) = surface {
                        let route = self.route_surface(surface);
                        if let InputRoute::Layer(layer_surface) = route {
                            if let Some(layer) = self.layer_surfaces.get_mut(&layer_surface) {
                                layer.pointer_pos = pos;
                            }
                            let modifiers = self.modifiers;
                            self.push_routed(
                                route,
                                Event::MouseMove {
                                    x: pos.0,
                                    y: pos.1,
                                    modifiers,
                                },
                            );
                        }
                    }
                }
            }
            op::POINTER_EVENT_LEAVE => {
                let _serial = r.uint();
                let surface = r.object();
                if self.pointer_surface == surface {
                    self.pointer_surface = None;
                }
                if let Some(surface) = surface {
                    let route = self.route_surface(surface);
                    self.push_routed(route, Event::PointerLeave);
                }
            }
            op::POINTER_EVENT_MOTION => {
                let _time = r.uint();
                if let (Some(x), Some(y)) = (r.fixed(), r.fixed()) {
                    let pos = (x.to_f64().round() as i32, y.to_f64().round() as i32);
                    self.pointer_pos = pos;
                    let route = self.pointer_route();
                    if let InputRoute::Layer(layer_surface) = route {
                        if let Some(layer) = self.layer_surfaces.get_mut(&layer_surface) {
                            layer.pointer_pos = pos;
                        }
                    }
                    let modifiers = self.modifiers;
                    self.push_routed(
                        route,
                        Event::MouseMove {
                            x: pos.0,
                            y: pos.1,
                            modifiers,
                        },
                    );
                }
            }
            op::POINTER_EVENT_BUTTON => {
                if let Some(serial) = r.uint() {
                    self.last_serial = serial;
                    self.last_button_serial = serial;
                }
                let _time = r.uint();
                if let (Some(button), Some(state)) = (r.uint(), r.uint()) {
                    let button = button_from_linux(button);
                    let route = self.pointer_route();
                    let (x, y) = match route {
                        InputRoute::Layer(layer_surface) => self
                            .layer_surfaces
                            .get(&layer_surface)
                            .map(|l| l.pointer_pos)
                            .unwrap_or(self.pointer_pos),
                        _ => self.pointer_pos,
                    };
                    let modifiers = self.modifiers;
                    self.push_routed(
                        route,
                        if state != 0 {
                            Event::MouseDown {
                                x,
                                y,
                                button,
                                modifiers,
                            }
                        } else {
                            Event::MouseUp {
                                x,
                                y,
                                button,
                                modifiers,
                            }
                        },
                    );
                }
            }
            op::POINTER_EVENT_AXIS => {
                let _time = r.uint();
                if let (Some(axis), Some(value)) = (r.uint(), r.fixed()) {
                    // Axis values are in surface-coordinate units; libinput
                    // reports ~15 per wheel notch. Convert to lines.
                    let lines = (value.to_f64() / 15.0) as f32;
                    let (dx, dy) = if axis == 0 {
                        (0.0, lines)
                    } else {
                        (lines, 0.0)
                    };
                    let route = self.pointer_route();
                    let (x, y) = match route {
                        InputRoute::Layer(layer_surface) => self
                            .layer_surfaces
                            .get(&layer_surface)
                            .map(|l| l.pointer_pos)
                            .unwrap_or(self.pointer_pos),
                        _ => self.pointer_pos,
                    };
                    let modifiers = self.modifiers;
                    self.push_routed(
                        route,
                        Event::Wheel {
                            x,
                            y,
                            delta_x: dx,
                            delta_y: dy,
                            modifiers,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    fn dispatch_keyboard(&mut self, opcode: u16, r: &mut ArgReader) {
        match opcode {
            op::KEYBOARD_EVENT_KEYMAP => {
                let format = r.uint().unwrap_or(0);
                let size = r.uint().unwrap_or(0) as usize;
                if let Some(fd) = self.fds.pop_front() {
                    if format == 1 && size > 0 {
                        if let Some(text) = read_fd_text(fd, size) {
                            let keymap = Keymap::parse(&text);
                            if !keymap.is_empty() {
                                self.keymap = keymap;
                            }
                        }
                    }
                    unsafe { close(fd) };
                }
            }
            op::KEYBOARD_EVENT_ENTER => {
                if let Some(serial) = r.uint() {
                    self.last_serial = serial;
                }
                let surface = r.object();
                self.keyboard_surface = surface;
                if let Some(surface) = surface {
                    let route = self.route_surface(surface);
                    self.push_routed(route, Event::Focus(true));
                }
            }
            op::KEYBOARD_EVENT_LEAVE => {
                let _serial = r.uint();
                let surface = r.object();
                if self.keyboard_surface == surface {
                    self.keyboard_surface = None;
                }
                self.repeat_key = None;
                self.repeat_layer = None;
                if let Some(surface) = surface {
                    let route = self.route_surface(surface);
                    self.push_routed(route, Event::Focus(false));
                }
            }
            op::KEYBOARD_EVENT_MODIFIERS => {
                let _serial = r.uint();
                if let Some(depressed) = r.uint() {
                    self.modifiers = modifiers_from_xkb_mask(depressed);
                    self.caps_lock = depressed & 2 != 0;
                }
            }
            op::KEYBOARD_EVENT_REPEAT_INFO => {
                if let (Some(rate), Some(delay)) = (r.int(), r.int()) {
                    self.repeat_rate = rate;
                    self.repeat_delay = delay;
                }
            }
            op::KEYBOARD_EVENT_KEY => {
                if let Some(serial) = r.uint() {
                    self.last_serial = serial;
                }
                let _time = r.uint();
                if let (Some(code), Some(state)) = (r.uint(), r.uint()) {
                    let pressed = state != 0;
                    let key =
                        translate_key(&self.keymap, code, self.modifiers.shift, self.caps_lock);
                    let modifiers = self.modifiers;
                    // Dead-key compose fallback when no IME is
                    // driving text-input: show the accent as
                    // preedit, commit the composed character.
                    if pressed
                        && !(self.ti_enabled && self.ti_state.active)
                        && !modifiers.ctrl
                        && !modifiers.alt
                    {
                        let sym = self
                            .keymap
                            .symbol(code, usize::from(modifiers.shift))
                            .map(|s| s.to_string());
                        if let Some(dead) = sym.as_deref().and_then(DeadKey::from_keysym_name) {
                            let route = self.keyboard_route();
                            match self.compose.dead_key(dead) {
                                ComposeOutcome::Pending(comp) => {
                                    self.push_routed(route, Event::Preedit(Some(comp)));
                                }
                                ComposeOutcome::Commit(text) => {
                                    self.push_routed(route, Event::Preedit(None));
                                    self.push_routed(route, Event::Text(text));
                                }
                                ComposeOutcome::Pass(_) => {}
                            }
                            return;
                        }
                    }
                    let route = self.keyboard_route();
                    self.push_routed(
                        route,
                        Event::Key {
                            key,
                            pressed,
                            modifiers,
                        },
                    );
                    if pressed {
                        self.maybe_text(key, modifiers, route);
                        if self.repeat_rate > 0 && self.repeat_delay >= 0 {
                            self.repeat_key = Some((
                                key,
                                Instant::now() + Duration::from_millis(self.repeat_delay as u64),
                            ));
                            self.repeat_layer = match route {
                                InputRoute::Layer(layer_surface) => Some(layer_surface),
                                _ => None,
                            };
                        }
                    } else if matches!(self.repeat_key, Some((k, _)) if k == key) {
                        self.repeat_key = None;
                        self.repeat_layer = None;
                    }
                }
            }
            _ => {}
        }
    }

    // ---- data device (clipboard / primary / drag-and-drop) ---------------

    fn is_source(&self, id: u32) -> bool {
        [
            &self.selection_source,
            &self.primary_source,
            &self.drag_source,
        ]
        .iter()
        .any(|s| s.as_ref().map(|s| s.id) == Some(id))
    }

    fn destroy_offer(&mut self, id: u32) {
        if let Some(offer) = self.offers.remove(&id) {
            let opcode = match offer.kind {
                OfferKind::Primary => op::PRIMARY_OFFER_DESTROY,
                _ => op::DATA_OFFER_DESTROY,
            };
            self.send_best_effort(&Message::new(id, opcode, Vec::new()));
        }
        if self.selection_offer == Some(id) {
            self.selection_offer = None;
        }
        if self.primary_offer == Some(id) {
            self.primary_offer = None;
        }
        if self.drag_offer == Some(id) {
            self.drag_offer = None;
        }
    }

    fn destroy_source(&mut self, source: SourceState) {
        // wl_data_source.destroy and zwp_primary_selection_source.destroy
        // are both opcode 1.
        self.send_best_effort(&Message::new(
            source.id,
            op::DATA_SOURCE_DESTROY,
            Vec::new(),
        ));
    }

    fn create_source(&mut self, content: SourceContent, primary: bool) -> Option<SourceState> {
        let manager = if primary {
            self.primary_manager?
        } else {
            self.data_device_manager?
        };
        let id = self.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(id);
        let create_op = if primary {
            op::PSM_CREATE_SOURCE
        } else {
            op::DDM_CREATE_DATA_SOURCE
        };
        self.send_best_effort(&Message::new(manager, create_op, w.finish()));
        for mime in content.mimes() {
            let mut w = ArgWriter::new();
            w.string(Some(mime));
            let offer_op = if primary {
                op::PRIMARY_SOURCE_OFFER
            } else {
                op::DATA_SOURCE_OFFER
            };
            self.send_best_effort(&Message::new(id, offer_op, w.finish()));
        }
        Some(SourceState { id, content })
    }

    /// Start receiving `mime` from an offer over a pipe; completion is
    /// delivered as an event by `service_pending_reads`.
    fn receive_offer(
        &mut self,
        offer_id: u32,
        mime: &str,
        kind: ReadKind,
        pos: (i32, i32),
        finish_offer: Option<u32>,
        action: Option<dnd::DropAction>,
    ) -> bool {
        if self.pending_reads.len() >= 16 {
            return false;
        }
        let primary = self
            .offers
            .get(&offer_id)
            .map(|o| o.kind == OfferKind::Primary)
            .unwrap_or(false);
        let mut fds = [0 as c_int; 2];
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
            return false;
        }
        let (read_fd, write_fd) = (fds[0], fds[1]);
        let mut w = ArgWriter::new();
        w.string(Some(mime));
        let opcode = if primary {
            op::PRIMARY_OFFER_RECEIVE
        } else {
            op::DATA_OFFER_RECEIVE
        };
        let msg = Message::new(offer_id, opcode, w.finish());
        if send_with_fd(&self.stream, &msg.to_bytes(), Some(write_fd)).is_err() {
            unsafe {
                close(read_fd);
                close(write_fd);
            }
            self.mark_closed();
            return false;
        }
        unsafe { close(write_fd) };
        set_nonblocking(read_fd);
        self.pending_reads.push(PendingRead {
            fd: read_fd,
            buf: Vec::new(),
            kind,
            pos,
            finish_offer,
            action,
        });
        true
    }

    fn service_pending_reads(&mut self) {
        let mut completed: Vec<PendingRead> = Vec::new();
        let mut i = 0;
        while i < self.pending_reads.len() {
            let mut chunk = [0u8; 16384];
            let n = unsafe {
                read(
                    self.pending_reads[i].fd,
                    chunk.as_mut_ptr() as *mut c_void,
                    chunk.len(),
                )
            };
            if n > 0 {
                let cap = match self.pending_reads[i].kind {
                    ReadKind::Drop => dnd::MAX_URI_LIST_BYTES,
                    ReadKind::Text | ReadKind::Image => crate::clipboard::MAX_CLIPBOARD_BYTES,
                };
                if self.pending_reads[i].buf.len() + n as usize > cap {
                    // Oversize selection/drop: fail it (empty
                    // delivery) instead of buffering without bound
                    // from a peer that never closes the pipe.
                    self.pending_reads[i].buf = Vec::new();
                    completed.push(self.pending_reads.remove(i));
                } else {
                    self.pending_reads[i]
                        .buf
                        .extend_from_slice(&chunk[..n as usize]);
                    i += 1;
                }
            } else if n == 0 {
                completed.push(self.pending_reads.remove(i));
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    i += 1;
                } else {
                    completed.push(self.pending_reads.remove(i));
                }
            }
        }
        for read in completed {
            unsafe { close(read.fd) };
            match read.kind {
                ReadKind::Text => {
                    crate::push_bounded(
                        &mut self.queue,
                        Event::PasteText(String::from_utf8_lossy(&read.buf).into_owned()),
                    );
                }
                ReadKind::Image => {
                    crate::push_bounded(
                        &mut self.queue,
                        Event::PasteImage {
                            mime: "image/png".into(),
                            bytes: read.buf,
                        },
                    );
                }
                ReadKind::Drop => {
                    let paths = dnd::parse_uri_list(&String::from_utf8_lossy(&read.buf));
                    crate::push_bounded(
                        &mut self.queue,
                        Event::DropFiles {
                            paths,
                            x: read.pos.0,
                            y: read.pos.1,
                            action: read.action,
                            // Wayland Move: source deletes after
                            // wl_data_offer.finish.
                            source_deletes: read.action == Some(dnd::DropAction::Move),
                        },
                    );
                }
            }
            if let Some(offer_id) = read.finish_offer {
                // Hold finish until the app confirms its plan.
                self.pending_drop_finish = Some((offer_id, Instant::now()));
            }
        }
    }

    fn dispatch_data_device(&mut self, opcode: u16, r: &mut ArgReader) {
        match opcode {
            op::DATA_DEVICE_EVENT_DATA_OFFER => {
                if let Some(id) = r.new_id() {
                    if self.offers.len() < 64 {
                        self.offers.insert(
                            id,
                            OfferState {
                                kind: OfferKind::Selection,
                                mimes: Vec::new(),
                                source_actions: 0,
                                action: None,
                            },
                        );
                    }
                }
            }
            op::DATA_DEVICE_EVENT_ENTER => {
                let serial = r.uint().unwrap_or(0);
                self.last_serial = serial;
                let _surface = r.object();
                let x = r.fixed().map(|f| f.to_f64().round() as i32).unwrap_or(0);
                let y = r.fixed().map(|f| f.to_f64().round() as i32).unwrap_or(0);
                let offer_id = r.object().unwrap_or(0);
                self.drag_pos = (x, y);
                if offer_id != 0 {
                    if let Some(offer) = self.offers.get_mut(&offer_id) {
                        offer.kind = OfferKind::Drag;
                    }
                    self.drag_offer = Some(offer_id);
                    let accepts = self
                        .offers
                        .get(&offer_id)
                        .map(|o| o.mimes.iter().any(|m| m == "text/uri-list"))
                        .unwrap_or(false);
                    let mut w = ArgWriter::new();
                    w.uint(serial);
                    w.string(accepts.then_some("text/uri-list"));
                    self.send_best_effort(&Message::new(
                        offer_id,
                        op::DATA_OFFER_ACCEPT,
                        w.finish(),
                    ));
                    if self.data_device_version >= 3 {
                        // Accept Copy and Move (never Ask: no
                        // mid-drop menu); the compositor picks
                        // from the source's actions + modifiers
                        // and reports it via wl_data_offer.action.
                        // Preferred follows live modifiers, copy
                        // being the safe default.
                        let accepted = dnd::WAYLAND_ACTION_COPY | dnd::WAYLAND_ACTION_MOVE;
                        let preferred = if self.modifiers.shift && !self.modifiers.ctrl {
                            dnd::WAYLAND_ACTION_MOVE
                        } else {
                            dnd::WAYLAND_ACTION_COPY
                        };
                        let mut w = ArgWriter::new();
                        w.uint(accepted);
                        w.uint(preferred);
                        self.send_best_effort(&Message::new(
                            offer_id,
                            op::DATA_OFFER_SET_ACTIONS,
                            w.finish(),
                        ));
                    }
                }
                let action = self
                    .drag_offer
                    .and_then(|id| self.offers.get(&id))
                    .and_then(|o| o.action);
                crate::push_bounded(&mut self.queue, Event::DragOver { x, y, action });
            }
            op::DATA_DEVICE_EVENT_MOTION => {
                let _time = r.uint();
                let x = r.fixed().map(|f| f.to_f64().round() as i32).unwrap_or(0);
                let y = r.fixed().map(|f| f.to_f64().round() as i32).unwrap_or(0);
                self.drag_pos = (x, y);
                let action = self
                    .drag_offer
                    .and_then(|id| self.offers.get(&id))
                    .and_then(|o| o.action);
                crate::push_bounded(&mut self.queue, Event::DragOver { x, y, action });
            }
            op::DATA_DEVICE_EVENT_LEAVE => {
                if let Some(id) = self.drag_offer.take() {
                    self.destroy_offer(id);
                }
                crate::push_bounded(&mut self.queue, Event::DragLeave);
            }
            op::DATA_DEVICE_EVENT_DROP => {
                let pos = self.drag_pos;
                let negotiated = self
                    .drag_offer
                    .and_then(|id| self.offers.get(&id))
                    .and_then(|offer| {
                        offer.action.or_else(|| {
                            dnd::negotiate_wayland_action(
                                offer.source_actions,
                                dnd::WAYLAND_ACTION_COPY | dnd::WAYLAND_ACTION_MOVE,
                                dnd::WAYLAND_ACTION_COPY,
                            )
                        })
                    })
                    .or(Some(dnd::DropAction::Copy));
                match self.drag_offer.take() {
                    Some(id)
                        if self
                            .offers
                            .get(&id)
                            .map(|o| o.mimes.iter().any(|m| m == "text/uri-list"))
                            .unwrap_or(false) =>
                    {
                        if !self.receive_offer(
                            id,
                            "text/uri-list",
                            ReadKind::Drop,
                            pos,
                            Some(id),
                            negotiated,
                        ) {
                            crate::push_bounded(
                                &mut self.queue,
                                Event::DropFiles {
                                    paths: Vec::new(),
                                    x: pos.0,
                                    y: pos.1,
                                    action: negotiated,
                                    source_deletes: false,
                                },
                            );
                            self.destroy_offer(id);
                        }
                    }
                    Some(id) => {
                        crate::push_bounded(
                            &mut self.queue,
                            Event::DropFiles {
                                paths: Vec::new(),
                                x: pos.0,
                                y: pos.1,
                                action: negotiated,
                                source_deletes: false,
                            },
                        );
                        self.destroy_offer(id);
                    }
                    None => {}
                }
            }
            op::DATA_DEVICE_EVENT_SELECTION => {
                let offer_id = r.object().unwrap_or(0);
                if let Some(old) = self.selection_offer.take() {
                    if old != offer_id {
                        self.destroy_offer(old);
                    }
                }
                if offer_id != 0 {
                    if let Some(offer) = self.offers.get_mut(&offer_id) {
                        offer.kind = OfferKind::Selection;
                    }
                    self.selection_offer = Some(offer_id);
                }
            }
            _ => {}
        }
    }

    fn dispatch_primary_device(&mut self, opcode: u16, r: &mut ArgReader) {
        match opcode {
            op::PRIMARY_DEVICE_EVENT_DATA_OFFER => {
                if let Some(id) = r.new_id() {
                    if self.offers.len() < 64 {
                        self.offers.insert(
                            id,
                            OfferState {
                                kind: OfferKind::Primary,
                                mimes: Vec::new(),
                                source_actions: 0,
                                action: None,
                            },
                        );
                    }
                }
            }
            op::PRIMARY_DEVICE_EVENT_SELECTION => {
                let offer_id = r.object().unwrap_or(0);
                if let Some(old) = self.primary_offer.take() {
                    if old != offer_id {
                        self.destroy_offer(old);
                    }
                }
                if offer_id != 0 {
                    self.primary_offer = Some(offer_id);
                }
            }
            _ => {}
        }
    }

    fn dispatch_offer(&mut self, id: u32, opcode: u16, r: &mut ArgReader) {
        // wl_data_offer.offer and zwp_primary_selection_offer.offer are
        // both opcode 0 with a mime string.
        if opcode == op::DATA_OFFER_EVENT_OFFER {
            if let Some(Some(mime)) = r.string() {
                if let Some(offer) = self.offers.get_mut(&id) {
                    if offer.mimes.len() < 64
                        && mime.len() <= dnd::MAX_MIME_BYTES
                        && !mime
                            .chars()
                            .any(|c| c.is_control() || dnd::is_format_char(c))
                    {
                        offer.mimes.push(mime);
                    }
                }
            }
        }
        if opcode == op::DATA_OFFER_EVENT_SOURCE_ACTIONS {
            let bits = r.uint().unwrap_or(0);
            if let Some(offer) = self.offers.get_mut(&id) {
                offer.source_actions = bits;
            }
        } else if opcode == op::DATA_OFFER_EVENT_ACTION {
            let bits = r.uint().unwrap_or(0);
            let action = dnd::wayland_action_from_bits(bits);
            if let Some(offer) = self.offers.get_mut(&id) {
                offer.action = action;
            }
            // Surface the negotiated action live so the app can
            // paint the right badge/highlight during the drag.
            if self.drag_offer == Some(id) {
                let (x, y) = self.drag_pos;
                crate::push_bounded(&mut self.queue, Event::DragOver { x, y, action });
            }
        }
    }

    fn dispatch_source(&mut self, id: u32, opcode: u16, r: &mut ArgReader) {
        let is_primary = self.primary_source.as_ref().map(|s| s.id) == Some(id);
        let is_drag = self.drag_source.as_ref().map(|s| s.id) == Some(id);
        let send_op = if is_primary {
            op::PRIMARY_SOURCE_EVENT_SEND
        } else {
            op::DATA_SOURCE_EVENT_SEND
        };
        let cancelled_op = if is_primary {
            op::PRIMARY_SOURCE_EVENT_CANCELLED
        } else {
            op::DATA_SOURCE_EVENT_CANCELLED
        };
        if opcode == send_op {
            if is_drag {
                if let Some(state) = &mut self.drag_state {
                    state.on_send();
                }
            }
            let mime = r.string().flatten().unwrap_or_default();
            if let Some(fd) = self.fds.pop_front() {
                let content = if is_primary {
                    self.primary_source.as_ref().map(|s| s.content.clone())
                } else if is_drag {
                    self.drag_source.as_ref().map(|s| s.content.clone())
                } else {
                    self.selection_source.as_ref().map(|s| s.content.clone())
                };
                match content.and_then(|c| c.bytes_for(&mime)) {
                    Some(bytes) => write_fd_async(fd, bytes),
                    None => unsafe {
                        close(fd);
                    },
                }
            }
        } else if opcode == cancelled_op {
            if is_drag {
                if let Some(source) = self.drag_source.take() {
                    self.destroy_source(source);
                }
                // Pre-v3 compositors report a taken drop as
                // send-then-cancelled; the model resolves that as
                // accepted instead of "drag cancelled".
                let accepted = self
                    .drag_state
                    .take()
                    .and_then(|mut state| state.on_cancelled())
                    .unwrap_or(false);
                crate::push_bounded(&mut self.queue, Event::DragFinished { accepted });
            } else if is_primary {
                if let Some(source) = self.primary_source.take() {
                    self.destroy_source(source);
                }
            } else if let Some(source) = self.selection_source.take() {
                self.destroy_source(source);
            }
        } else if opcode == op::DATA_SOURCE_EVENT_DND_FINISHED && is_drag {
            if let Some(source) = self.drag_source.take() {
                self.destroy_source(source);
            }
            let accepted = self
                .drag_state
                .take()
                .and_then(|mut state| state.on_finished())
                .unwrap_or(true);
            crate::push_bounded(&mut self.queue, Event::DragFinished { accepted });
        } else if is_drag && opcode == op::DATA_SOURCE_EVENT_TARGET {
            let mime = r.string().flatten();
            if let Some(state) = &mut self.drag_state {
                state.on_target(mime.as_deref());
            }
        } else if is_drag && opcode == op::DATA_SOURCE_EVENT_DND_DROP_PERFORMED {
            if let Some(state) = &mut self.drag_state {
                state.on_drop_performed();
            }
        } else if is_drag && opcode == op::DATA_SOURCE_EVENT_ACTION {
            let bits = r.uint().unwrap_or(0);
            if let Some(state) = &mut self.drag_state {
                state.on_action(bits);
            }
        }
    }

    fn request_offer_files(&mut self, offer: Option<u32>) {
        // Best file payload first (GNOME carries cut), then
        // uri-list, then plain text.
        const FILE_MIMES: [&str; 5] = [
            crate::clipboard::GNOME_COPIED_FILES,
            crate::clipboard::CRABBY_CLIP_TARGET,
            "text/uri-list",
            "text/plain;charset=utf-8",
            "text/plain",
        ];
        let mime = offer.and_then(|id| {
            self.offers.get(&id).and_then(|o| {
                FILE_MIMES
                    .iter()
                    .find(|m| o.mimes.iter().any(|om| om == *m))
                    .map(|m| (id, *m))
            })
        });
        match mime {
            Some((id, mime)) => {
                if !self.receive_offer(id, mime, ReadKind::Text, (0, 0), None, None) {
                    crate::push_bounded(&mut self.queue, Event::PasteText(String::new()));
                }
            }
            None => {
                crate::push_bounded(&mut self.queue, Event::PasteText(String::new()));
            }
        }
    }

    fn request_offer_text(&mut self, offer: Option<u32>) {
        let mime = offer.and_then(|id| {
            self.offers.get(&id).and_then(|o| {
                TEXT_MIMES
                    .iter()
                    .find(|m| o.mimes.iter().any(|om| om == *m))
                    .map(|m| (id, *m))
            })
        });
        match mime {
            Some((id, mime)) => {
                if !self.receive_offer(id, mime, ReadKind::Text, (0, 0), None, None) {
                    crate::push_bounded(&mut self.queue, Event::PasteText(String::new()));
                }
            }
            None => {
                crate::push_bounded(&mut self.queue, Event::PasteText(String::new()));
            }
        }
    }

    fn maybe_text(&mut self, key: Key, modifiers: Modifiers, route: InputRoute) {
        if modifiers.ctrl || modifiers.alt || modifiers.meta {
            return;
        }
        // An active text-input IME commits text itself; forwarding
        // the raw key as text too would double every character.
        if self.ti_enabled && self.ti_state.active {
            return;
        }
        let text = match key {
            Key::Char(c) if !c.is_control() => Some(c.to_string()),
            Key::Space => Some(" ".to_string()),
            _ => None,
        };
        if let Some(text) = text {
            if self.compose.is_composing() && text.chars().count() == 1 {
                match self.compose.character(text.chars().next().unwrap()) {
                    ComposeOutcome::Commit(composed) => {
                        self.push_routed(route, Event::Preedit(None));
                        self.push_routed(route, Event::Text(composed));
                        return;
                    }
                    _ => {}
                }
            }
            self.push_routed(route, Event::Text(text));
        }
    }

    /// Synthesize a due key-repeat, routed to whichever
    /// surface (toplevel or layer) the key was pressed on.
    fn synthesize_repeat(&mut self) {
        if let Some((key, at)) = self.repeat_key {
            if self.repeat_rate > 0 && Instant::now() >= at {
                let modifiers = self.modifiers;
                let route = match self.repeat_layer {
                    Some(layer_surface) => InputRoute::Layer(layer_surface),
                    None => InputRoute::Toplevel,
                };
                self.push_routed(
                    route,
                    Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                    },
                );
                self.maybe_text(key, modifiers, route);
                let interval = Duration::from_millis((1000 / self.repeat_rate.max(1)) as u64);
                self.repeat_key = Some((key, Instant::now() + interval));
            }
        }
    }

    fn create_buffer(&mut self, width: u32, height: u32) -> Option<usize> {
        let buf = self.create_shm_buffer(width, height)?;
        self.buffers.push(buf);
        Some(self.buffers.len() - 1)
    }

    /// Create one `wl_shm` buffer (memfd + pool + buffer); the
    /// caller owns it in whichever pool (toplevel or layer).
    fn create_shm_buffer(&mut self, width: u32, height: u32) -> Option<ShmBuffer> {
        let stride = width.checked_mul(4)?;
        let len = (stride as usize).checked_mul(height as usize)?;
        let name = CString::new("crabbyfiles-shm").ok()?;
        let fd = unsafe { memfd_create(name.as_ptr(), MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let ok = unsafe { ftruncate(fd, len as i64) } == 0;
        let ptr = if ok {
            unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    fd,
                    0,
                )
            }
        } else {
            ptr::null_mut()
        };
        if ptr.is_null() || ptr as isize == -1 {
            unsafe { close(fd) };
            return None;
        }
        let pool = self.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(pool);
        // fd argument: travels via SCM_RIGHTS, not in the byte stream.
        w.int(len as i32);
        let msg = Message::new(self.shm, op::SHM_CREATE_POOL, w.finish());
        if send_with_fd(&self.stream, &msg.to_bytes(), Some(fd)).is_err() {
            unsafe {
                munmap(ptr, len);
                close(fd);
            }
            self.mark_closed();
            return None;
        }
        unsafe { close(fd) };

        let buffer = self.ids.alloc();
        let mut w = ArgWriter::new();
        w.new_id(buffer);
        w.int(0); // offset
        w.int(width as i32);
        w.int(height as i32);
        w.int(stride as i32);
        w.uint(self.shm_format);
        self.send_best_effort(&Message::new(pool, op::SHM_POOL_CREATE_BUFFER, w.finish()));
        // The pool is no longer needed once the buffer exists.
        self.send_best_effort(&Message::new(pool, op::SHM_POOL_DESTROY, Vec::new()));

        Some(ShmBuffer {
            id: buffer,
            ptr: ptr as *mut u8,
            len,
            width,
            height,
            busy: false,
        })
    }

    fn destroy_buffer(&mut self, index: usize) {
        let buf = self.buffers.remove(index);
        self.destroy_shm_buffer(buf);
    }

    fn destroy_shm_buffer(&mut self, buf: ShmBuffer) {
        if !self.closed {
            self.send_best_effort(&Message::new(buf.id, op::BUFFER_DESTROY, Vec::new()));
        }
        unsafe { munmap(buf.ptr as *mut c_void, buf.len) };
    }
}

/// mmap an fd read-only and decode as UTF-8 (keymap text).
fn read_fd_text(fd: RawFd, size: usize) -> Option<String> {
    if size == 0 || size > 4 * 1024 * 1024 {
        return None; // keymaps are tens of KiB; refuse absurd mappings
    }
    let ptr = unsafe { mmap(ptr::null_mut(), size, PROT_READ, MAP_PRIVATE, fd, 0) };
    if ptr.is_null() || ptr as isize == -1 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) }.to_vec();
    unsafe { munmap(ptr, size) };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Some(text.trim_end_matches('\0').to_string())
}

impl Window for WaylandWindow {
    fn next_event(&mut self, timeout: Duration) -> Option<Event> {
        if self
            .pending_drop_finish
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > Duration::from_secs(2))
        {
            self.confirm_external_drop(true);
        }
        if !self.closed {
            // One pump may yield no unified event at all (buffer release,
            // pointer enter, keymap, modifiers, a partial chunk), so keep
            // pumping until an event is queued or the deadline passes
            // instead of returning a spurious None mid-burst.
            let deadline = Instant::now() + timeout;
            let mut first = true;
            loop {
                // Already-queued events return promptly: first pump is
                // non-blocking, later pumps wait out the deadline.
                let remaining = if first && !self.queue.is_empty() {
                    Duration::ZERO
                } else {
                    deadline.saturating_duration_since(Instant::now())
                };
                first = false;
                // Wake in time for key repeat if one is pending.
                let wait = match self.repeat_key {
                    Some((_, at)) if self.repeat_rate > 0 => {
                        remaining.min(at.saturating_duration_since(Instant::now()))
                    }
                    _ => remaining,
                };
                let _ = self.pump(wait);
                if !self.queue.is_empty() || self.closed {
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                // Avoid a busy spin if poll returns instantly with no
                // data (EINTR / spurious wakeup).
                if wait.is_zero() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        self.synthesize_repeat();
        self.queue.pop_front()
    }

    fn present(&mut self, framebuffer: &[u32], width: u32, height: u32) {
        self.present_region(framebuffer, width, height, (0, 0, width, height));
    }

    fn present_region(
        &mut self,
        framebuffer: &[u32],
        width: u32,
        height: u32,
        region: (u32, u32, u32, u32),
    ) {
        if width == 0 || height == 0 {
            return;
        }
        let pixels = match (width as usize).checked_mul(height as usize) {
            Some(n) if framebuffer.len() >= n => n,
            _ => return,
        };
        if !self.configured || self.closed {
            if !self.closed {
                self.pending_frame = Some((framebuffer[..pixels].to_vec(), width, height));
            }
            return;
        }
        // Pick a free buffer of the right size, else create one (up to 4),
        // else defer until the compositor releases one.
        let index = match self
            .buffers
            .iter()
            .position(|b| !b.busy && b.width == width && b.height == height)
        {
            Some(i) => i,
            None => {
                // Drop free buffers of the wrong size first.
                let mut i = 0;
                while i < self.buffers.len() {
                    if !self.buffers[i].busy
                        && (self.buffers[i].width != width || self.buffers[i].height != height)
                    {
                        self.destroy_buffer(i);
                    } else {
                        i += 1;
                    }
                }
                if self.buffers.len() >= 4 {
                    self.pending_frame = Some((framebuffer[..pixels].to_vec(), width, height));
                    return;
                }
                match self.create_buffer(width, height) {
                    Some(i) => i,
                    None => return,
                }
            }
        };
        let buf = &mut self.buffers[index];
        unsafe {
            ptr::copy_nonoverlapping(framebuffer.as_ptr() as *const u8, buf.ptr, pixels * 4);
        }
        buf.busy = true;
        let buffer_id = buf.id;

        // HiDPI: with a viewport, the buffer is device pixels and
        // the destination is the logical size (fractional scaling);
        // without one, set_buffer_scale tells the compositor the
        // integer factor. Both are double-buffered surface state
        // applied by the commit below.
        if let Some(viewport) = self.viewport {
            let dest = (self.width, self.height);
            if self.last_viewport_dest != Some(dest) {
                self.last_viewport_dest = Some(dest);
                let mut w = ArgWriter::new();
                w.int(dest.0 as i32);
                w.int(dest.1 as i32);
                self.send_best_effort(&Message::new(
                    viewport,
                    op::VIEWPORT_SET_DESTINATION,
                    w.finish(),
                ));
            }
            if self.last_buffer_scale != 1 && self.compositor_version >= 3 {
                self.last_buffer_scale = 1;
                let mut w = ArgWriter::new();
                w.int(1);
                self.send_best_effort(&Message::new(
                    self.surface,
                    op::SURFACE_SET_BUFFER_SCALE,
                    w.finish(),
                ));
            }
        } else if self.compositor_version >= 3 {
            let buffer_scale = self.scale.integer_buffer_scale();
            if self.last_buffer_scale != buffer_scale {
                self.last_buffer_scale = buffer_scale;
                let mut w = ArgWriter::new();
                w.int(buffer_scale);
                self.send_best_effort(&Message::new(
                    self.surface,
                    op::SURFACE_SET_BUFFER_SCALE,
                    w.finish(),
                ));
            }
        }

        let mut w = ArgWriter::new();
        w.object(buffer_id);
        w.int(0);
        w.int(0);
        self.send_best_effort(&Message::new(self.surface, op::SURFACE_ATTACH, w.finish()));
        // Damage only the changed region; the buffer copy above stays
        // full because buffers rotate and may hold an older frame.
        let dx = region.0.min(width);
        let dy = region.1.min(height);
        let dw = region.2.min(width - dx).max(1);
        let dh = region.3.min(height - dy).max(1);
        let mut w = ArgWriter::new();
        w.int(dx as i32);
        w.int(dy as i32);
        w.int(dw as i32);
        w.int(dh as i32);
        let damage_op = if self.compositor_version >= 4 {
            op::SURFACE_DAMAGE_BUFFER
        } else {
            op::SURFACE_DAMAGE
        };
        self.send_best_effort(&Message::new(self.surface, damage_op, w.finish()));
        self.send_best_effort(&Message::new(self.surface, op::SURFACE_COMMIT, Vec::new()));
    }

    fn set_title(&mut self, title: &str) {
        if self.toplevel == 0 {
            return;
        }
        let mut w = ArgWriter::new();
        w.string(Some(title));
        self.send_best_effort(&Message::new(
            self.toplevel,
            op::TOPLEVEL_SET_TITLE,
            w.finish(),
        ));
        if self.configured {
            self.send_best_effort(&Message::new(self.surface, op::SURFACE_COMMIT, Vec::new()));
        }
    }

    fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn scale_factor(&self) -> f32 {
        self.scale.get()
    }

    fn set_text_input_rect(&mut self, rect: Option<(f32, f32, f32, f32)>) {
        if rect == self.ti_rect {
            return;
        }
        self.ti_rect = rect;
        let Some(ti) = self.text_input else {
            return;
        };
        match rect {
            Some((x, y, w, h)) => {
                if !self.ti_enabled {
                    self.ti_enabled = true;
                    self.send_best_effort(&Message::new(ti, op::TEXT_INPUT_ENABLE, Vec::new()));
                    // Surrounding text unknown at this layer; the
                    // app still honors delete-surrounding requests.
                    let mut writer = ArgWriter::new();
                    writer.string(Some(""));
                    writer.uint(0);
                    writer.uint(0);
                    self.send_best_effort(&Message::new(
                        ti,
                        op::TEXT_INPUT_SET_SURROUNDING_TEXT,
                        writer.finish(),
                    ));
                    let mut writer = ArgWriter::new();
                    writer.uint(0); // hint: none
                    writer.uint(0); // purpose: normal
                    self.send_best_effort(&Message::new(
                        ti,
                        op::TEXT_INPUT_SET_CONTENT_TYPE,
                        writer.finish(),
                    ));
                }
                let mut writer = ArgWriter::new();
                writer.int(x.round() as i32);
                writer.int(y.round() as i32);
                writer.int(w.round().max(1.0) as i32);
                writer.int(h.round().max(1.0) as i32);
                self.send_best_effort(&Message::new(
                    ti,
                    op::TEXT_INPUT_SET_CURSOR_RECTANGLE,
                    writer.finish(),
                ));
                self.text_input_commit();
            }
            None => {
                if self.ti_enabled {
                    self.ti_enabled = false;
                    self.send_best_effort(&Message::new(ti, op::TEXT_INPUT_DISABLE, Vec::new()));
                    self.text_input_commit();
                    if self.compose.is_composing() {
                        self.compose.cancel();
                        crate::push_bounded(&mut self.queue, Event::Preedit(None));
                    }
                }
            }
        }
    }
    // set_cursor: not implemented on Wayland yet (no cursor theme);
    // the trait default is a no-op.

    fn set_clipboard_text(&mut self, text: String) {
        let Some(device) = self.data_device else {
            return;
        };
        let Some(source) = self.create_source(SourceContent::Text(text), false) else {
            return;
        };
        let mut w = ArgWriter::new();
        w.object(source.id);
        w.uint(self.last_serial);
        self.send_best_effort(&Message::new(
            device,
            op::DATA_DEVICE_SET_SELECTION,
            w.finish(),
        ));
        if let Some(old) = self.selection_source.replace(source) {
            self.destroy_source(old);
        }
    }

    fn set_clipboard_files(&mut self, paths: &[PathBuf], cut: bool) {
        let Some(device) = self.data_device else {
            return;
        };
        let Some(source) = self.create_source(
            SourceContent::Files {
                paths: paths.to_vec(),
                cut,
                clipboard: true,
            },
            false,
        ) else {
            return;
        };
        let mut w = ArgWriter::new();
        w.object(source.id);
        w.uint(self.last_serial);
        self.send_best_effort(&Message::new(
            device,
            op::DATA_DEVICE_SET_SELECTION,
            w.finish(),
        ));
        if let Some(old) = self.selection_source.replace(source) {
            self.destroy_source(old);
        }
    }

    fn request_clipboard_text(&mut self) {
        let offer = self.selection_offer;
        self.request_offer_text(offer);
    }

    fn request_clipboard_files(&mut self) {
        let offer = self.selection_offer;
        self.request_offer_files(offer);
    }

    fn request_clipboard_image(&mut self) {
        let offer = self.selection_offer.filter(|id| {
            self.offers
                .get(id)
                .map(|o| o.mimes.iter().any(|m| m == "image/png"))
                .unwrap_or(false)
        });
        match offer {
            Some(id) => {
                if !self.receive_offer(id, "image/png", ReadKind::Image, (0, 0), None, None) {
                    crate::push_bounded(
                        &mut self.queue,
                        Event::PasteImage {
                            mime: "image/png".into(),
                            bytes: Vec::new(),
                        },
                    );
                }
            }
            None => {
                crate::push_bounded(
                    &mut self.queue,
                    Event::PasteImage {
                        mime: "image/png".into(),
                        bytes: Vec::new(),
                    },
                );
            }
        }
    }

    fn set_primary_text(&mut self, text: String) {
        let Some(device) = self.primary_device else {
            return;
        };
        let Some(source) = self.create_source(SourceContent::Text(text), true) else {
            return;
        };
        let mut w = ArgWriter::new();
        w.object(source.id);
        w.uint(self.last_serial);
        self.send_best_effort(&Message::new(
            device,
            op::PRIMARY_DEVICE_SET_SELECTION,
            w.finish(),
        ));
        if let Some(old) = self.primary_source.replace(source) {
            self.destroy_source(old);
        }
    }

    fn request_primary_text(&mut self) {
        let offer = self.primary_offer;
        self.request_offer_text(offer);
    }

    fn layer_shell_version(&self) -> Option<u32> {
        WaylandWindow::layer_shell_version(self)
    }
    fn create_layer_surface(&mut self, config: LayerSurfaceConfig) -> Result<u32, String> {
        WaylandWindow::create_layer_surface(self, config).map_err(|e| e.to_string())
    }
    fn reconfigure_layer_surface(
        &mut self,
        layer_surface: u32,
        config: LayerSurfaceConfig,
    ) -> Result<(), String> {
        WaylandWindow::reconfigure_layer_surface(self, layer_surface, config)
    }
    fn present_layer_surface(
        &mut self,
        layer_surface: u32,
        framebuffer: &[u32],
        width: u32,
        height: u32,
    ) -> Result<LayerPresentOutcome, String> {
        WaylandWindow::present_layer_surface(self, layer_surface, framebuffer, width, height)
    }
    fn next_layer_event(&mut self) -> Option<LayerSurfaceEvent> {
        WaylandWindow::next_layer_event(self)
    }
    fn layer_surface_scale(&self, layer_surface: u32) -> Option<f32> {
        WaylandWindow::layer_surface_scale(self, layer_surface)
    }
    fn destroy_layer_surface(&mut self, layer_surface: u32) -> bool {
        WaylandWindow::destroy_layer_surface(self, layer_surface)
    }
    fn confirm_external_drop(&mut self, accepted: bool) {
        if let Some((offer_id, _at)) = self.pending_drop_finish.take() {
            if accepted && self.data_device_version >= 3 {
                self.send_best_effort(&Message::new(offer_id, op::DATA_OFFER_FINISH, Vec::new()));
            }
            // Rejected: destroy without finish, so the source
            // sees a cancelled drop and keeps its originals.
            self.destroy_offer(offer_id);
        }
    }

    fn file_drag_support(&self) -> dnd::DragOutSupport {
        if self.data_device.is_some() {
            dnd::DragOutSupport::Supported {
                protocol: dnd::DragProtocol::WaylandDataDevice,
                actions: &dnd::OFFERED_ACTIONS,
            }
        } else if self.data_device_manager.is_none() {
            dnd::DragOutSupport::Unsupported {
                reason: "compositor does not advertise wl_data_device_manager",
            }
        } else {
            dnd::DragOutSupport::Unsupported {
                reason: "no wl_data_device for this seat",
            }
        }
    }

    fn start_file_drag(&mut self, paths: &[PathBuf]) -> dnd::DragStartOutcome {
        if paths.is_empty() {
            return dnd::DragStartOutcome::Rejected {
                reason: "nothing to drag",
            };
        }
        // No data device = protocol unavailable in this session,
        // which is Unsupported, not a rejected attempt.
        let Some(device) = self.data_device else {
            return match self.file_drag_support() {
                dnd::DragOutSupport::Unsupported { reason } => {
                    dnd::DragStartOutcome::Unsupported { reason }
                }
                dnd::DragOutSupport::Supported { .. } => dnd::DragStartOutcome::Rejected {
                    reason: "no wl_data_device for this seat",
                },
            };
        };
        // start_drag needs the serial of the button press that
        // began the drag; without one the compositor silently
        // refuses, so say so instead of reporting a started drag.
        let serial = if self.last_button_serial != 0 {
            self.last_button_serial
        } else {
            self.last_serial
        };
        if serial == 0 {
            return dnd::DragStartOutcome::Rejected {
                reason: "no input serial for wl_data_device.start_drag",
            };
        }
        let Some(source) = self.create_source(
            SourceContent::Files {
                paths: paths.to_vec(),
                cut: false,
                clipboard: false,
            },
            false,
        ) else {
            return dnd::DragStartOutcome::Unsupported {
                reason: "compositor does not advertise wl_data_device_manager",
            };
        };
        if self.data_device_version >= 3 {
            let mut w = ArgWriter::new();
            w.uint(dnd::wayland_action_bits(&dnd::OFFERED_ACTIONS));
            self.send_best_effort(&Message::new(
                source.id,
                op::DATA_SOURCE_SET_ACTIONS,
                w.finish(),
            ));
        }
        let mut w = ArgWriter::new();
        w.object(source.id);
        w.object(self.surface);
        w.object(0); // no drag icon surface
        w.uint(serial);
        self.send_best_effort(&Message::new(
            device,
            op::DATA_DEVICE_START_DRAG,
            w.finish(),
        ));
        if let Some(old) = self.drag_source.replace(source) {
            // A superseded drag still owes the app its verdict.
            self.destroy_source(old);
            crate::push_bounded(&mut self.queue, Event::DragFinished { accepted: false });
        }
        self.drag_state = Some(dnd::WaylandDragSource::new());
        dnd::DragStartOutcome::Started {
            protocol: dnd::DragProtocol::WaylandDataDevice,
        }
    }
}

impl Drop for WaylandWindow {
    fn drop(&mut self) {
        for fd in self.fds.drain(..) {
            unsafe { close(fd) };
        }
        for read in self.pending_reads.drain(..) {
            unsafe { close(read.fd) };
        }
        if !self.closed {
            if self.toplevel != 0 {
                self.send_best_effort(&Message::new(
                    self.toplevel,
                    op::TOPLEVEL_DESTROY,
                    Vec::new(),
                ));
            }
            if self.xdg_surface != 0 {
                self.send_best_effort(&Message::new(
                    self.xdg_surface,
                    op::XDG_SURFACE_DESTROY,
                    Vec::new(),
                ));
            }
            if self.surface != 0 {
                self.send_best_effort(&Message::new(self.surface, op::SURFACE_DESTROY, Vec::new()));
            }
            if let Some(id) = self.pointer.take() {
                self.send_best_effort(&Message::new(id, op::POINTER_RELEASE, Vec::new()));
            }
            if let Some(id) = self.keyboard.take() {
                self.send_best_effort(&Message::new(id, op::KEYBOARD_RELEASE, Vec::new()));
            }
            if let Some(id) = self.seat.take() {
                self.send_best_effort(&Message::new(id, op::SEAT_RELEASE, Vec::new()));
            }
            if self.wm_base != 0 {
                self.send_best_effort(&Message::new(self.wm_base, op::WM_BASE_DESTROY, Vec::new()));
            }
            let layer_ids: Vec<u32> = self.layer_surfaces.keys().copied().collect();
            for id in layer_ids {
                self.destroy_layer_surface(id);
            }
            // zwlr_layer_shell_v1.destroy exists since v3.
            if let Some(shell) = self.layer_shell.take() {
                if self.layer_shell_version >= 3 {
                    self.send_best_effort(&Message::new(
                        shell,
                        layer_shell::SHELL_DESTROY,
                        Vec::new(),
                    ));
                }
            }
        }
        while !self.buffers.is_empty() {
            let buf = self.buffers.remove(0);
            if !self.closed {
                self.send_best_effort(&Message::new(buf.id, op::BUFFER_DESTROY, Vec::new()));
            }
            unsafe { munmap(buf.ptr as *mut c_void, buf.len) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wayland::Fixed;
    use std::collections::HashMap;
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::sync::{Arc, Mutex};

    #[test]
    fn socket_path_resolution() {
        assert_eq!(
            socket_path_from(None, Some("/run/user/1000")).unwrap(),
            PathBuf::from("/run/user/1000/wayland-0")
        );
        assert_eq!(
            socket_path_from(Some("wayland-1"), Some("/run/user/1000")).unwrap(),
            PathBuf::from("/run/user/1000/wayland-1")
        );
        assert_eq!(
            socket_path_from(Some("/tmp/custom.sock"), None).unwrap(),
            PathBuf::from("/tmp/custom.sock")
        );
        assert!(socket_path_from(Some("wayland-0"), None).is_err());
        assert!(socket_path_from(Some(""), Some("")).is_err());
    }

    #[test]
    fn key_translation_fallback_and_keymap() {
        let empty = Keymap::default();
        assert_eq!(translate_key(&empty, 30, false, false), Key::Char('a'));
        assert_eq!(translate_key(&empty, 30, true, false), Key::Char('A'));
        assert_eq!(translate_key(&empty, 2, false, true), Key::Char('1')); // caps ≠ shift
        assert_eq!(translate_key(&empty, 28, false, false), Key::Enter);
        assert_eq!(translate_key(&empty, 57, false, false), Key::Space);
        assert_eq!(translate_key(&empty, 59, false, false), Key::F(1));
        assert_eq!(translate_key(&empty, 999, false, false), Key::Unknown(999));

        // A layout where the physical A key produces 'q' (AZERTY-like).
        let keymap = Keymap::parse(
            "xkb_keycodes {\n <AC01> = 38;\n <RTRN> = 36;\n};\n\
             xkb_symbols {\n key <AC01> { [ q, Q ] };\n key <RTRN> { [ Return ] };\n};",
        );
        assert!(!keymap.is_empty());
        assert_eq!(translate_key(&keymap, 30, false, false), Key::Char('q'));
        assert_eq!(translate_key(&keymap, 30, true, false), Key::Char('Q'));
        assert_eq!(translate_key(&keymap, 28, false, false), Key::Enter);
    }

    #[test]
    fn modifiers_and_buttons() {
        let m = modifiers_from_xkb_mask(1 | 4 | 64);
        assert!(m.shift && m.ctrl && m.meta && !m.alt);
        assert_eq!(button_from_linux(0x110), MouseButton::Left);
        assert_eq!(button_from_linux(0x111), MouseButton::Right);
        assert_eq!(button_from_linux(0x112), MouseButton::Middle);
    }

    #[derive(Default)]
    struct FakeState {
        binds: HashMap<String, (u32, u32)>, // interface -> (id, version)
        title: String,
        app_id: String,
        acked_serial: u32,
        ponged_serial: u32,
        attached_buffer: u32,
        damage: Option<(i32, i32, i32, i32)>,
        pool_pixels: Vec<u8>,
        got_pointer: bool,
        got_keyboard: bool,
        viewport_dest: Option<(i32, i32)>,
        buffer_scale: Option<i32>,
        ti_enabled: bool,
        ti_cursor_rect: Option<(i32, i32, i32, i32)>,
        ti_commits: u32,
        layer_namespace: String,
        layer_anchor: u32,
        layer_exclusive_zone: i32,
        layer_acked_serial: u32,
        layer_destroyed: bool,
        layer_attached_buffer: u32,
        layer_damage: Option<(i32, i32, i32, i32)>,
        layer_viewport_dest: Option<(i32, i32)>,
        layer_buffer_scale: Option<i32>,
        layer_pool_pixels: Vec<u8>,
        layer_commits: u32,
        layer_input_region: Option<u32>,
        layer_input_rects: Vec<(i32, i32, i32, i32)>,
        layer_viewport_destroyed: bool,
        layer_fractional_destroyed: bool,
        layer_size: (u32, u32),
        layer_output: u32,
        layer_set_layer: Option<u32>,
    }

    struct Fake {
        stream: UnixStream,
        inbuf: Vec<u8>,
        fds: VecDeque<RawFd>,
        state: Arc<Mutex<FakeState>>,
        registry: u32,
        surface: u32,
        xdg_surface: u32,
        toplevel: u32,
        seat: u32,
        pointer: u32,
        keyboard: u32,
        pool_fd: Option<RawFd>,
        configured_sent: bool,
        attached: bool,
        events_sent: bool,
        viewport: u32,
        text_input: u32,
        advertise_layer_shell: bool,
        layer_surface: u32,
        layer_wl_surface: u32,
        layer_configured_sent: bool,
        layer_viewport: u32,
        layer_fractional: u32,
        layer_attached: bool,
        layer_input_sent: bool,
        pools: HashMap<u32, RawFd>,
        buffer_fds: HashMap<u32, RawFd>,
        region: u32,
        region_rects: Vec<(i32, i32, i32, i32)>,
    }

    impl Fake {
        fn send(&self, msg: &Message) {
            send_with_fd(&self.stream, &msg.to_bytes(), None).unwrap();
        }
        fn send_fd(&self, msg: &Message, fd: RawFd) {
            send_with_fd(&self.stream, &msg.to_bytes(), Some(fd)).unwrap();
        }
        fn read_one(&mut self) -> Option<Message> {
            loop {
                if let Some((msg, n)) = decode_message(&self.inbuf) {
                    self.inbuf.drain(..n);
                    return Some(msg);
                }
                if !poll_readable(&self.stream, Duration::from_secs(5)) {
                    return None;
                }
                let mut buf = [0u8; 8192];
                match recv_chunk(&self.stream, &mut buf) {
                    Ok((0, _)) => return None,
                    Ok((n, fds)) => {
                        self.inbuf.extend_from_slice(&buf[..n]);
                        self.fds.extend(fds);
                    }
                    Err(_) => return None,
                }
            }
        }
        fn global(&self, name: u32, interface: &str, version: u32) {
            let mut w = ArgWriter::new();
            w.uint(name);
            w.string(Some(interface));
            w.uint(version);
            self.send(&Message::new(self.registry, 0, w.finish()));
        }
        fn run(mut self) {
            while let Some(msg) = self.read_one() {
                self.handle(msg);
            }
            if let Some(fd) = self.pool_fd.take() {
                unsafe { close(fd) };
            }
        }
        fn handle(&mut self, msg: Message) {
            let mut r = ArgReader::new(&msg.payload);
            let binds = self.state.lock().unwrap().binds.clone();
            let id_of = |iface: &str| binds.get(iface).map(|b| b.0).unwrap_or(0);
            match (msg.object_id, msg.opcode) {
                (WL_DISPLAY_ID, 1) => {
                    self.registry = r.new_id().unwrap();
                    self.global(1, "wl_compositor", 6);
                    self.global(2, "wl_shm", 1);
                    self.global(3, "wl_seat", 9);
                    self.global(4, "xdg_wm_base", 6);
                    self.global(5, "wl_output", 4);
                    self.global(6, "wp_fractional_scale_manager_v1", 1);
                    self.global(7, "wp_viewporter", 1);
                    self.global(8, "zwp_text_input_manager_v3", 1);
                    if self.advertise_layer_shell {
                        // Advertise past our cap to prove capping.
                        self.global(9, "zwlr_layer_shell_v1", 99);
                    }
                }
                (WL_DISPLAY_ID, 0) => {
                    let callback = r.new_id().unwrap();
                    let mut w = ArgWriter::new();
                    w.uint(0);
                    self.send(&Message::new(callback, 0, w.finish()));
                }
                (id, 0) if id == self.registry && self.registry != 0 => {
                    // wl_registry.bind
                    let _name = r.uint().unwrap();
                    let interface = r.string().unwrap().unwrap();
                    let version = r.uint().unwrap();
                    let new_id = r.new_id().unwrap();
                    self.state
                        .lock()
                        .unwrap()
                        .binds
                        .insert(interface.clone(), (new_id, version));
                    match interface.as_str() {
                        "wl_seat" => {
                            self.seat = new_id;
                            let mut w = ArgWriter::new();
                            w.uint(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD);
                            self.send(&Message::new(
                                new_id,
                                op::SEAT_EVENT_CAPABILITIES,
                                w.finish(),
                            ));
                        }
                        "wl_shm" => {
                            for format in [SHM_FORMAT_ARGB8888, SHM_FORMAT_XRGB8888] {
                                let mut w = ArgWriter::new();
                                w.uint(format);
                                self.send(&Message::new(new_id, op::SHM_EVENT_FORMAT, w.finish()));
                            }
                        }
                        _ => {}
                    }
                }
                (id, op::SEAT_GET_POINTER) if id == self.seat && id != 0 => {
                    self.pointer = r.new_id().unwrap();
                    self.state.lock().unwrap().got_pointer = true;
                }
                (id, op::SEAT_GET_KEYBOARD) if id == self.seat && id != 0 => {
                    self.keyboard = r.new_id().unwrap();
                    self.state.lock().unwrap().got_keyboard = true;
                }
                (id, op::COMPOSITOR_CREATE_SURFACE) if id == id_of("wl_compositor") => {
                    let surface = r.new_id().unwrap();
                    if self.surface == 0 {
                        self.surface = surface;
                    } else {
                        self.layer_wl_surface = surface;
                    }
                }
                (id, op::COMPOSITOR_CREATE_REGION) if id == id_of("wl_compositor") => {
                    self.region = r.new_id().unwrap();
                    self.region_rects.clear();
                }
                (id, op::REGION_ADD) if id == self.region && id != 0 => {
                    let rect = (
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                    );
                    self.region_rects.push(rect);
                }
                (id, layer_shell::SHELL_GET_LAYER_SURFACE)
                    if id == id_of("zwlr_layer_shell_v1") && id != 0 =>
                {
                    self.layer_surface = r.new_id().unwrap();
                    let _wl_surface = r.object().unwrap();
                    let output = r.object().unwrap();
                    self.state.lock().unwrap().layer_output = output;
                    let _layer = r.uint().unwrap();
                    let namespace = r.string().unwrap().unwrap();
                    self.state.lock().unwrap().layer_namespace = namespace;
                }
                (id, layer_shell::SURFACE_SET_ANCHOR) if id == self.layer_surface && id != 0 => {
                    self.state.lock().unwrap().layer_anchor = r.uint().unwrap();
                }
                (id, layer_shell::SURFACE_SET_SIZE) if id == self.layer_surface && id != 0 => {
                    let size = (r.uint().unwrap(), r.uint().unwrap());
                    self.state.lock().unwrap().layer_size = size;
                }
                (id, layer_shell::SURFACE_SET_LAYER) if id == self.layer_surface && id != 0 => {
                    self.state.lock().unwrap().layer_set_layer = r.uint();
                }
                (id, layer_shell::SURFACE_SET_EXCLUSIVE_ZONE)
                    if id == self.layer_surface && id != 0 =>
                {
                    self.state.lock().unwrap().layer_exclusive_zone = r.int().unwrap();
                }
                (id, layer_shell::SURFACE_ACK_CONFIGURE) if id == self.layer_surface && id != 0 => {
                    self.state.lock().unwrap().layer_acked_serial = r.uint().unwrap();
                }
                (id, layer_shell::SURFACE_DESTROY) if id == self.layer_surface && id != 0 => {
                    self.state.lock().unwrap().layer_destroyed = true;
                }
                (id, op::SURFACE_COMMIT) if id == self.layer_wl_surface && id != 0 => {
                    self.state.lock().unwrap().layer_commits += 1;
                    if !self.layer_configured_sent {
                        self.layer_configured_sent = true;
                        let mut w = ArgWriter::new();
                        w.uint(77); // serial
                        w.uint(1920);
                        w.uint(48);
                        self.send(&Message::new(
                            self.layer_surface,
                            layer_shell::SURFACE_EVENT_CONFIGURE,
                            w.finish(),
                        ));
                    } else if self.layer_attached && !self.layer_input_sent {
                        self.layer_input_sent = true;
                        self.send_layer_input_events();
                    }
                }
                (id, op::SURFACE_ATTACH) if id == self.layer_wl_surface && id != 0 => {
                    let buffer = r.object().unwrap();
                    self.layer_attached = true;
                    self.state.lock().unwrap().layer_attached_buffer = buffer;
                    if let Some(fd) = self.buffer_fds.get(&buffer).copied() {
                        let file =
                            std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
                        let mut pixels = vec![0u8; 16];
                        file.read_exact_at(&mut pixels, 0).unwrap();
                        self.state.lock().unwrap().layer_pool_pixels = pixels;
                    }
                }
                (id, op::SURFACE_DAMAGE_BUFFER) if id == self.layer_wl_surface && id != 0 => {
                    let d = (
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                    );
                    self.state.lock().unwrap().layer_damage = Some(d);
                }
                (id, op::SURFACE_SET_BUFFER_SCALE) if id == self.layer_wl_surface && id != 0 => {
                    self.state.lock().unwrap().layer_buffer_scale = r.int();
                }
                (id, op::SURFACE_SET_INPUT_REGION) if id == self.layer_wl_surface && id != 0 => {
                    let region = r.object().unwrap();
                    let mut state = self.state.lock().unwrap();
                    state.layer_input_region = Some(region);
                    state.layer_input_rects = if region == 0 {
                        Vec::new()
                    } else {
                        self.region_rects.clone()
                    };
                }
                (id, op::VIEWPORT_SET_DESTINATION) if id == self.layer_viewport && id != 0 => {
                    let dest = (r.int().unwrap(), r.int().unwrap());
                    self.state.lock().unwrap().layer_viewport_dest = Some(dest);
                }
                (id, op::VIEWPORT_DESTROY) if id == self.layer_viewport && id != 0 => {
                    self.state.lock().unwrap().layer_viewport_destroyed = true;
                }
                (id, op::FRACTIONAL_SCALE_DESTROY) if id == self.layer_fractional && id != 0 => {
                    self.state.lock().unwrap().layer_fractional_destroyed = true;
                }
                (id, op::WM_BASE_GET_XDG_SURFACE) if id == id_of("xdg_wm_base") => {
                    self.xdg_surface = r.new_id().unwrap();
                    let _surface = r.object().unwrap();
                }
                (id, op::WM_BASE_PONG) if id == id_of("xdg_wm_base") => {
                    self.state.lock().unwrap().ponged_serial = r.uint().unwrap();
                }
                (id, op::XDG_SURFACE_GET_TOPLEVEL) if id == self.xdg_surface && id != 0 => {
                    self.toplevel = r.new_id().unwrap();
                }
                (id, op::XDG_SURFACE_ACK_CONFIGURE) if id == self.xdg_surface && id != 0 => {
                    self.state.lock().unwrap().acked_serial = r.uint().unwrap();
                }
                (id, op::TOPLEVEL_SET_TITLE) if id == self.toplevel && id != 0 => {
                    self.state.lock().unwrap().title = r.string().unwrap().unwrap();
                }
                (id, op::TOPLEVEL_SET_APP_ID) if id == self.toplevel && id != 0 => {
                    self.state.lock().unwrap().app_id = r.string().unwrap().unwrap();
                }
                (id, op::SHM_CREATE_POOL) if id == id_of("wl_shm") => {
                    let pool = r.new_id().unwrap();
                    let _size = r.int().unwrap();
                    self.pool_fd = self.fds.pop_front();
                    if let Some(fd) = self.pool_fd {
                        self.pools.insert(pool, fd);
                    }
                }
                (id, op::SHM_POOL_CREATE_BUFFER) if self.pools.contains_key(&id) => {
                    let buffer = r.new_id().unwrap();
                    if let Some(fd) = self.pools.get(&id).copied() {
                        self.buffer_fds.insert(buffer, fd);
                    }
                }
                (id, op::FRACTIONAL_MANAGER_GET_FRACTIONAL_SCALE)
                    if id == id_of("wp_fractional_scale_manager_v1") =>
                {
                    let fractional = r.new_id().unwrap();
                    let surface = r.object().unwrap();
                    // Toplevel preferred 180/120 = 150%; the layer
                    // surface gets 150/120 = 125% so tests prove
                    // per-surface scale, not the toplevel's.
                    let numerator = if surface == self.layer_wl_surface && surface != 0 {
                        self.layer_fractional = fractional;
                        150
                    } else {
                        180
                    };
                    let mut w = ArgWriter::new();
                    w.uint(numerator);
                    self.send(&Message::new(
                        fractional,
                        op::FRACTIONAL_SCALE_EVENT_PREFERRED_SCALE,
                        w.finish(),
                    ));
                }
                (id, op::VIEWPORTER_GET_VIEWPORT) if id == id_of("wp_viewporter") => {
                    let viewport = r.new_id().unwrap();
                    let surface = r.object().unwrap();
                    if surface == self.layer_wl_surface && surface != 0 {
                        self.layer_viewport = viewport;
                    } else {
                        self.viewport = viewport;
                    }
                }
                (id, op::VIEWPORT_SET_DESTINATION) if id == self.viewport && id != 0 => {
                    let dest = (r.int().unwrap(), r.int().unwrap());
                    self.state.lock().unwrap().viewport_dest = Some(dest);
                }
                (id, op::SURFACE_SET_BUFFER_SCALE) if id == self.surface && id != 0 => {
                    self.state.lock().unwrap().buffer_scale = r.int();
                }
                (id, op::TEXT_INPUT_MANAGER_GET_TEXT_INPUT)
                    if id == id_of("zwp_text_input_manager_v3") =>
                {
                    self.text_input = r.new_id().unwrap();
                    let _seat = r.object().unwrap();
                    let mut w = ArgWriter::new();
                    w.object(self.surface);
                    self.send(&Message::new(
                        self.text_input,
                        op::TEXT_INPUT_EVENT_ENTER,
                        w.finish(),
                    ));
                }
                (id, op::TEXT_INPUT_ENABLE) if id == self.text_input && id != 0 => {
                    self.state.lock().unwrap().ti_enabled = true;
                }
                (id, op::TEXT_INPUT_DISABLE) if id == self.text_input && id != 0 => {
                    self.state.lock().unwrap().ti_enabled = false;
                }
                (id, op::TEXT_INPUT_SET_CURSOR_RECTANGLE) if id == self.text_input && id != 0 => {
                    let rect = (
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                    );
                    self.state.lock().unwrap().ti_cursor_rect = Some(rect);
                }
                (id, op::TEXT_INPUT_COMMIT) if id == self.text_input && id != 0 => {
                    let serial = {
                        let mut st = self.state.lock().unwrap();
                        st.ti_commits += 1;
                        st.ti_commits
                    };
                    if serial == 1 {
                        // Composition starts: preedit にほ.
                        let mut w = ArgWriter::new();
                        w.string(Some("にほ"));
                        w.int(6);
                        w.int(6);
                        self.send(&Message::new(
                            self.text_input,
                            op::TEXT_INPUT_EVENT_PREEDIT_STRING,
                            w.finish(),
                        ));
                    } else if serial == 2 {
                        // Conversion commits 日本, preedit clears.
                        let mut w = ArgWriter::new();
                        w.string(Some("日本"));
                        self.send(&Message::new(
                            self.text_input,
                            op::TEXT_INPUT_EVENT_COMMIT_STRING,
                            w.finish(),
                        ));
                        let mut w = ArgWriter::new();
                        w.string(None);
                        w.int(-1);
                        w.int(-1);
                        self.send(&Message::new(
                            self.text_input,
                            op::TEXT_INPUT_EVENT_PREEDIT_STRING,
                            w.finish(),
                        ));
                    }
                    if serial <= 2 {
                        let mut w = ArgWriter::new();
                        w.uint(serial);
                        self.send(&Message::new(
                            self.text_input,
                            op::TEXT_INPUT_EVENT_DONE,
                            w.finish(),
                        ));
                    }
                }
                (id, op::SURFACE_ATTACH) if id == self.surface && id != 0 => {
                    let buffer = r.object().unwrap();
                    self.attached = true;
                    self.state.lock().unwrap().attached_buffer = buffer;
                    if let Some(fd) = self.pool_fd {
                        let file = unsafe { std::fs::File::from_raw_fd(fd) };
                        let mut pixels = vec![0u8; 16];
                        file.read_exact_at(&mut pixels, 0).unwrap();
                        self.state.lock().unwrap().pool_pixels = pixels;
                        self.pool_fd = None; // File owns and closes it
                    }
                }
                (id, op::SURFACE_DAMAGE_BUFFER) if id == self.surface && id != 0 => {
                    let d = (
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                        r.int().unwrap(),
                    );
                    self.state.lock().unwrap().damage = Some(d);
                }
                (id, op::SURFACE_COMMIT) if id == self.surface && id != 0 => {
                    if !self.configured_sent {
                        self.configured_sent = true;
                        // xdg_toplevel.configure(800, 600, [activated])
                        let mut w = ArgWriter::new();
                        w.int(800);
                        w.int(600);
                        w.array(&4u32.to_le_bytes());
                        self.send(&Message::new(
                            self.toplevel,
                            op::TOPLEVEL_EVENT_CONFIGURE,
                            w.finish(),
                        ));
                        // xdg_surface.configure(42)
                        let mut w = ArgWriter::new();
                        w.uint(42);
                        self.send(&Message::new(
                            self.xdg_surface,
                            op::XDG_SURFACE_EVENT_CONFIGURE,
                            w.finish(),
                        ));
                        // xdg_wm_base.ping(7)
                        let mut w = ArgWriter::new();
                        w.uint(7);
                        self.send(&Message::new(
                            id_of("xdg_wm_base"),
                            op::WM_BASE_EVENT_PING,
                            w.finish(),
                        ));
                    } else if self.attached && !self.events_sent {
                        self.events_sent = true;
                        self.send_input_events();
                    }
                }
                _ => {}
            }
        }
        fn send_layer_input_events(&mut self) {
            // Release the presented buffer (unblocks a deferred
            // frame), then pointer + keyboard input addressed to
            // the layer surface only.
            let buffer = self.state.lock().unwrap().layer_attached_buffer;
            self.send(&Message::new(buffer, op::BUFFER_EVENT_RELEASE, Vec::new()));
            let mut w = ArgWriter::new();
            w.uint(11);
            w.object(self.layer_wl_surface);
            w.fixed(Fixed::from_int(100));
            w.fixed(Fixed::from_int(24));
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_ENTER,
                w.finish(),
            ));
            let mut w = ArgWriter::new();
            w.uint(200);
            w.fixed(Fixed::from_int(120));
            w.fixed(Fixed::from_int(24));
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_MOTION,
                w.finish(),
            ));
            for state in [1u32, 0] {
                let mut w = ArgWriter::new();
                w.uint(12);
                w.uint(201);
                w.uint(0x110);
                w.uint(state);
                self.send(&Message::new(
                    self.pointer,
                    op::POINTER_EVENT_BUTTON,
                    w.finish(),
                ));
            }
            let mut w = ArgWriter::new();
            w.uint(13);
            w.object(self.layer_wl_surface);
            w.array(&[]);
            self.send(&Message::new(
                self.keyboard,
                op::KEYBOARD_EVENT_ENTER,
                w.finish(),
            ));
            for state in [1u32, 0] {
                let mut w = ArgWriter::new();
                w.uint(14);
                w.uint(202);
                w.uint(30); // evdev KEY_A, no modifiers sent
                w.uint(state);
                self.send(&Message::new(
                    self.keyboard,
                    op::KEYBOARD_EVENT_KEY,
                    w.finish(),
                ));
            }
            let mut w = ArgWriter::new();
            w.uint(15);
            w.object(self.layer_wl_surface);
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_LEAVE,
                w.finish(),
            ));
            let mut w = ArgWriter::new();
            w.uint(16);
            w.object(self.layer_wl_surface);
            self.send(&Message::new(
                self.keyboard,
                op::KEYBOARD_EVENT_LEAVE,
                w.finish(),
            ));
        }
        fn send_input_events(&mut self) {
            // Buffer release.
            let buffer = self.state.lock().unwrap().attached_buffer;
            self.send(&Message::new(buffer, op::BUFFER_EVENT_RELEASE, Vec::new()));
            // Pointer enter/motion/button/axis.
            let mut w = ArgWriter::new();
            w.uint(1);
            w.object(self.surface);
            w.fixed(Fixed::from_int(10));
            w.fixed(Fixed::from_int(20));
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_ENTER,
                w.finish(),
            ));
            let mut w = ArgWriter::new();
            w.uint(100);
            w.fixed(Fixed::from_f64(12.5));
            w.fixed(Fixed::from_int(20));
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_MOTION,
                w.finish(),
            ));
            let mut w = ArgWriter::new();
            w.uint(2);
            w.uint(101);
            w.uint(0x110);
            w.uint(1);
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_BUTTON,
                w.finish(),
            ));
            let mut w = ArgWriter::new();
            w.uint(102);
            w.uint(0); // vertical
            w.fixed(Fixed::from_int(15));
            self.send(&Message::new(
                self.pointer,
                op::POINTER_EVENT_AXIS,
                w.finish(),
            ));
            // Keyboard enter + keymap (fd) + shift modifier + 'a' key.
            let mut w = ArgWriter::new();
            w.uint(3);
            w.object(self.surface);
            w.array(&[]);
            self.send(&Message::new(
                self.keyboard,
                op::KEYBOARD_EVENT_ENTER,
                w.finish(),
            ));
            let keymap = "xkb_keycodes { <AC01> = 38; };\n\
                          xkb_symbols { key <AC01> { [ a, A ] }; };\n";
            let name = CString::new("fake-keymap").unwrap();
            let fd = unsafe { memfd_create(name.as_ptr(), MFD_CLOEXEC) };
            assert!(fd >= 0);
            {
                let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                file.write_all(keymap.as_bytes()).unwrap();
                // Keep the fd: leak the File without closing.
                std::mem::forget(file);
            }
            let mut w = ArgWriter::new();
            w.uint(1); // format xkb v1
            w.uint(keymap.len() as u32);
            self.send_fd(
                &Message::new(self.keyboard, op::KEYBOARD_EVENT_KEYMAP, w.finish()),
                fd,
            );
            unsafe { close(fd) };
            let mut w = ArgWriter::new();
            w.uint(4);
            w.uint(1); // depressed: Shift
            w.uint(0);
            w.uint(0);
            w.uint(0);
            self.send(&Message::new(
                self.keyboard,
                op::KEYBOARD_EVENT_MODIFIERS,
                w.finish(),
            ));
            for state in [1u32, 0] {
                let mut w = ArgWriter::new();
                w.uint(5);
                w.uint(103);
                w.uint(30); // evdev KEY_A
                w.uint(state);
                self.send(&Message::new(
                    self.keyboard,
                    op::KEYBOARD_EVENT_KEY,
                    w.finish(),
                ));
            }
            // Close.
            self.send(&Message::new(
                self.toplevel,
                op::TOPLEVEL_EVENT_CLOSE,
                Vec::new(),
            ));
        }
    }

    use std::os::unix::io::FromRawFd;

    #[test]
    fn mock_compositor_end_to_end() {
        let (client, server) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(FakeState::default()));
        let fake = Fake {
            stream: server,
            inbuf: Vec::new(),
            fds: VecDeque::new(),
            state: state.clone(),
            registry: 0,
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            seat: 0,
            pointer: 0,
            keyboard: 0,
            pool_fd: None,
            configured_sent: false,
            attached: false,
            events_sent: false,
            viewport: 0,
            text_input: 0,
            advertise_layer_shell: false,
            layer_surface: 0,
            layer_wl_surface: 0,
            layer_configured_sent: false,
            layer_viewport: 0,
            layer_fractional: 0,
            layer_attached: false,
            layer_input_sent: false,
            pools: HashMap::new(),
            buffer_fds: HashMap::new(),
            region: 0,
            region_rects: Vec::new(),
        };
        let server_thread = std::thread::spawn(move || fake.run());

        let config = WindowConfig {
            title: "Mock Window".into(),
            width: 1180,
            height: 760,
        };
        let mut win = WaylandWindow::from_stream(client, &config).unwrap();
        // Configure size wins over the requested size.
        assert_eq!(win.size(), (800, 600));
        // No layer-shell global advertised: honest fallback,
        // creating a layer surface is an error, not a fake.
        assert_eq!(win.layer_shell_version(), None);
        assert!(win.layer_shell_status().contains("unavailable"));
        assert!(win
            .create_layer_surface(LayerSurfaceConfig::taskbar(48))
            .is_err());

        let frame = [0xFF112233u32, 0xFF445566, 0xFF778899, 0xFFAABBCC];
        win.present(&frame, 2, 2);

        let mut events = Vec::new();
        for _ in 0..24 {
            match win.next_event(Duration::from_secs(2)) {
                Some(Event::Close) => {
                    events.push(Event::Close);
                    break;
                }
                Some(e) => events.push(e),
                None => break,
            }
        }
        drop(win);
        server_thread.join().unwrap();

        assert!(
            events.contains(&Event::Resize {
                width: 800,
                height: 600
            }),
            "events: {events:?}"
        );
        assert!(events
            .iter()
            .any(|e| matches!(e, Event::MouseMove { x: 13, y: 20, .. })));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::MouseDown {
                button: MouseButton::Left,
                ..
            }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Wheel { delta_y, .. } if (*delta_y - 1.0).abs() < 0.01
        )));
        assert!(events.contains(&Event::Focus(true)));
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Key {
                key: Key::Char('A'),
                pressed: true,
                ..
            }
        )));
        assert!(events.contains(&Event::Text("A".to_string())));
        assert_eq!(events.last(), Some(&Event::Close));

        let state = state.lock().unwrap();
        assert_eq!(state.binds["wl_compositor"].1, 6); // capped version
        assert_eq!(state.binds["wl_shm"].1, 1);
        assert_eq!(state.binds["xdg_wm_base"].1, 5);
        assert_eq!(state.binds["wl_seat"].1, 5);
        assert_eq!(state.title, "Mock Window");
        assert_eq!(state.app_id, "crabbyfiles");
        assert_eq!(state.acked_serial, 42);
        assert_eq!(state.ponged_serial, 7);
        assert!(state.got_pointer && state.got_keyboard);
        assert_ne!(state.attached_buffer, 0);
        assert_eq!(state.damage, Some((0, 0, 2, 2)));
        let expected: Vec<u8> = frame.iter().flat_map(|p| p.to_le_bytes()).collect();
        assert_eq!(state.pool_pixels, expected);
    }

    #[test]
    fn mock_compositor_layer_shell_live_bind() {
        let (client, server) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(FakeState::default()));
        let fake = Fake {
            stream: server,
            inbuf: Vec::new(),
            fds: VecDeque::new(),
            state: state.clone(),
            registry: 0,
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            seat: 0,
            pointer: 0,
            keyboard: 0,
            pool_fd: None,
            configured_sent: false,
            attached: false,
            events_sent: false,
            viewport: 0,
            text_input: 0,
            advertise_layer_shell: true,
            layer_surface: 0,
            layer_wl_surface: 0,
            layer_configured_sent: false,
            layer_viewport: 0,
            layer_fractional: 0,
            layer_attached: false,
            layer_input_sent: false,
            pools: HashMap::new(),
            buffer_fds: HashMap::new(),
            region: 0,
            region_rects: Vec::new(),
        };
        let server_thread = std::thread::spawn(move || fake.run());
        let mut win = WaylandWindow::from_stream(client, &WindowConfig::default()).unwrap();
        // Advertised v99, bound capped at our MAX_VERSION.
        assert_eq!(win.layer_shell_version(), Some(layer_shell::MAX_VERSION));
        assert!(win.layer_shell_status().contains("available"));

        let id = win
            .create_layer_surface(LayerSurfaceConfig::taskbar(48))
            .unwrap();
        assert_eq!(
            win.layer_surface_state(id),
            Some(LayerState::AwaitingConfigure)
        );
        // Pump until the mock's configure is dispatched + acked.
        for _ in 0..20 {
            win.pump(Duration::from_millis(200)).unwrap();
            if matches!(
                win.layer_surface_state(id),
                Some(LayerState::Configured { .. })
            ) {
                break;
            }
        }
        assert_eq!(
            win.layer_surface_state(id),
            Some(LayerState::Configured {
                width: 1920,
                height: 48
            })
        );
        assert_eq!(
            win.layer_surface_config(id).unwrap().namespace,
            "crabby-taskbar"
        );
        // Shell-facing trait surface (what crabby-shell drives
        // through Box<dyn Window>): version, present, events.
        assert_eq!(
            <WaylandWindow as Window>::layer_shell_version(&win),
            Some(layer_shell::MAX_VERSION)
        );
        let frame = vec![0xFF010203u32; 2400 * 60];
        assert_eq!(
            <WaylandWindow as Window>::present_layer_surface(&mut win, id, &frame, 2400, 60),
            Ok(LayerPresentOutcome::Presented)
        );
        let mut saw_resize = false;
        while let Some(ev) = <WaylandWindow as Window>::next_layer_event(&mut win) {
            assert_eq!(ev.layer_surface, id);
            saw_resize |= ev.event
                == Event::Resize {
                    width: 1920,
                    height: 48,
                };
        }
        assert!(saw_resize, "configure Resize on the layer queue");
        // Reconfigure in place: taller taskbar + layer change.
        let mut taller = LayerSurfaceConfig::taskbar(56);
        taller.layer = layer_shell::Layer::Overlay;
        <WaylandWindow as Window>::reconfigure_layer_surface(&mut win, id, taller).unwrap();
        assert_eq!(win.layer_surface_config(id).unwrap().height, 56);
        // Namespace is immutable; unknown ids / outputs error.
        let mut renamed = LayerSurfaceConfig::taskbar(56);
        renamed.namespace = "crabby-other".into();
        assert!(win
            .reconfigure_layer_surface(id, renamed)
            .unwrap_err()
            .contains("immutable"));
        assert!(win
            .reconfigure_layer_surface(9999, LayerSurfaceConfig::taskbar(56))
            .is_err());
        assert!(win
            .create_layer_surface_on_output(LayerSurfaceConfig::notifications(360, 600), Some(9999))
            .is_err());
        assert!(win.destroy_layer_surface(id));
        assert!(!win.destroy_layer_surface(id), "second destroy is a no-op");
        // Let the mock observe ack + destroy before dropping.
        std::thread::sleep(Duration::from_millis(200));
        drop(win);
        server_thread.join().unwrap();
        let state = state.lock().unwrap();
        assert_eq!(
            state.binds["zwlr_layer_shell_v1"].1,
            layer_shell::MAX_VERSION
        );
        assert_eq!(state.layer_namespace, "crabby-taskbar");
        assert_eq!(
            state.layer_anchor,
            layer_shell::Anchor::BOTTOM.bits() | 4 | 8
        );
        assert_eq!(state.layer_acked_serial, 77);
        assert!(state.layer_destroyed);
        // Reconfigure reached the mock: new size, exclusive
        // zone follows the taller bar, set_layer overlay (3),
        // and the surface was compositor-placed (output null).
        assert_eq!(state.layer_size, (0, 56));
        assert_eq!(state.layer_exclusive_zone, 56);
        assert_eq!(state.layer_set_layer, Some(3));
        assert_eq!(state.layer_output, 0);
    }

    #[test]
    fn mock_compositor_layer_presentation_and_input() {
        let (client, server) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(FakeState::default()));
        let fake = Fake {
            stream: server,
            inbuf: Vec::new(),
            fds: VecDeque::new(),
            state: state.clone(),
            registry: 0,
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            seat: 0,
            pointer: 0,
            keyboard: 0,
            pool_fd: None,
            configured_sent: false,
            attached: false,
            events_sent: false,
            viewport: 0,
            text_input: 0,
            advertise_layer_shell: true,
            layer_surface: 0,
            layer_wl_surface: 0,
            layer_configured_sent: false,
            layer_viewport: 0,
            layer_fractional: 0,
            layer_attached: false,
            layer_input_sent: false,
            pools: HashMap::new(),
            buffer_fds: HashMap::new(),
            region: 0,
            region_rects: Vec::new(),
        };
        let server_thread = std::thread::spawn(move || fake.run());
        let mut win = WaylandWindow::from_stream(client, &WindowConfig::default()).unwrap();
        let id = win
            .create_layer_surface(LayerSurfaceConfig::taskbar(48))
            .unwrap();
        // Frame before configure: deferred, not attached early.
        // Mock configures 1920x48 logical at per-surface 125%
        // (toplevel is 150%), so device size is 2400x60.
        let frame = vec![0xFF112233u32; 2400 * 60];
        assert_eq!(
            win.present_layer_surface(id, &frame, 2400, 60).unwrap(),
            LayerPresentOutcome::DeferredAwaitingConfigure
        );
        // Pump: fractional scale + configure/ack auto-presents.
        for _ in 0..30 {
            win.pump(Duration::from_millis(100)).unwrap();
            if state.lock().unwrap().layer_attached_buffer != 0 {
                break;
            }
        }
        assert_eq!(win.layer_surface_scale(id), Some(1.25));
        // All pool buffers busy -> frame defers; a buffer
        // release presents it. (Busy is forced directly: the
        // mock's release may already have been pumped above,
        // which would make timing-based busy racy.)
        let busy_buffer = {
            let surface = win.layer_surfaces.get_mut(&id).unwrap();
            for buf in &mut surface.buffers {
                buf.busy = true;
            }
            surface.buffers[0].id
        };
        // Freeing is simulated by the release dispatch below;
        // first fill remaining pool slots.
        win.layer_surfaces.get_mut(&id).unwrap().buffers[0].busy = false;
        let frame2 = vec![0xFF445566u32; 2400 * 60];
        for _ in 0..4 {
            assert_eq!(
                win.present_layer_surface(id, &frame2, 2400, 60).unwrap(),
                LayerPresentOutcome::Presented
            );
        }
        assert_eq!(
            win.present_layer_surface(id, &frame, 2400, 60).unwrap(),
            LayerPresentOutcome::DeferredBuffersBusy
        );
        win.dispatch(Message::new(
            busy_buffer,
            op::BUFFER_EVENT_RELEASE,
            Vec::new(),
        ));
        assert!(
            win.layer_surfaces.get(&id).unwrap().pending_frame.is_none(),
            "release presented the deferred frame"
        );
        // Wrong size at known scale: named error, no stretch.
        let err = win.present_layer_surface(id, &frame, 1920, 48).unwrap_err();
        assert!(err.contains("expected 2400x60"), "{err}");
        // Input region: limit hits to a card, then clear.
        win.set_layer_input_region(id, Some(&[(0, 0, 480, 48)]))
            .unwrap();
        assert!(win
            .set_layer_input_region(id, Some(&[(0, 0, 0, 48)]))
            .is_err());
        // Pump release + layer input; release auto-presents frame2.
        let mut layer_events = Vec::new();
        for _ in 0..40 {
            match win.poll_layer_event(Duration::from_millis(250)) {
                Some(event) => {
                    assert_eq!(event.layer_surface, id);
                    let done = event.event == Event::Focus(false);
                    layer_events.push(event.event);
                    if done {
                        break;
                    }
                }
                None => break,
            }
        }
        // Layer input arrived on the layer queue...
        assert!(
            layer_events.contains(&Event::Resize {
                width: 1920,
                height: 48
            }),
            "{layer_events:?}"
        );
        assert!(
            layer_events.iter().any(
                |e| matches!(e, Event::ScaleChanged { scale } if (*scale - 1.25).abs() < 0.001)
            ),
            "{layer_events:?}"
        );
        assert!(layer_events
            .iter()
            .any(|e| matches!(e, Event::MouseMove { x: 120, y: 24, .. })));
        assert!(layer_events.iter().any(|e| matches!(
            e,
            Event::MouseDown {
                x: 120,
                y: 24,
                button: MouseButton::Left,
                ..
            }
        )));
        assert!(layer_events.contains(&Event::Focus(true)));
        assert!(layer_events.iter().any(|e| matches!(
            e,
            Event::Key {
                key: Key::Char('a'),
                pressed: true,
                ..
            }
        )));
        assert!(layer_events.contains(&Event::Text("a".to_string())));
        assert!(layer_events.contains(&Event::PointerLeave));
        // ...and none of it leaked into the toplevel queue.
        assert!(
            !win.queue.iter().any(|e| matches!(
                e,
                Event::MouseDown { .. }
                    | Event::MouseMove { x: 120, .. }
                    | Event::Key { .. }
                    | Event::Text(_)
            )),
            "toplevel queue leaked layer input: {:?}",
            win.queue
        );
        assert!(win.destroy_layer_surface(id));
        assert!(win.present_layer_surface(id, &frame, 2400, 60).is_err());
        std::thread::sleep(Duration::from_millis(200));
        drop(win);
        server_thread.join().unwrap();
        let state = state.lock().unwrap();
        assert_ne!(state.layer_attached_buffer, 0);
        assert_eq!(state.layer_viewport_dest, Some((1920, 48)));
        assert_eq!(state.layer_damage, Some((0, 0, 2400, 60)));
        // Initial commit + auto-present + deferred frame2 +
        // input-region commit.
        assert!(state.layer_commits >= 4, "commits {}", state.layer_commits);
        let expected: Vec<u8> = [0xFF112233u32; 4]
            .iter()
            .flat_map(|px| px.to_le_bytes())
            .collect();
        assert_eq!(state.layer_pool_pixels, expected);
        assert_eq!(state.layer_input_rects, vec![(0, 0, 480, 48)]);
        assert!(state.layer_viewport_destroyed);
        assert!(state.layer_fractional_destroyed);
        assert!(state.layer_destroyed);
    }

    #[test]
    fn mock_compositor_fractional_scale_and_text_input() {
        let (client, server) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(FakeState::default()));
        let fake = Fake {
            stream: server,
            inbuf: Vec::new(),
            fds: VecDeque::new(),
            state: state.clone(),
            registry: 0,
            surface: 0,
            xdg_surface: 0,
            toplevel: 0,
            seat: 0,
            pointer: 0,
            keyboard: 0,
            pool_fd: None,
            configured_sent: false,
            attached: false,
            events_sent: false,
            viewport: 0,
            text_input: 0,
            advertise_layer_shell: false,
            layer_surface: 0,
            layer_wl_surface: 0,
            layer_configured_sent: false,
            layer_viewport: 0,
            layer_fractional: 0,
            layer_attached: false,
            layer_input_sent: false,
            pools: HashMap::new(),
            buffer_fds: HashMap::new(),
            region: 0,
            region_rects: Vec::new(),
        };
        let server_thread = std::thread::spawn(move || fake.run());
        let mut win = WaylandWindow::from_stream(client, &WindowConfig::default()).unwrap();
        assert_eq!(win.size(), (800, 600)); // logical

        // Fractional scale 180/120 arrives; app is told 1.5.
        let mut saw_scale = false;
        for _ in 0..20 {
            match win.next_event(Duration::from_millis(500)) {
                Some(Event::ScaleChanged { scale }) if (scale - 1.5).abs() < 0.001 => {
                    saw_scale = true;
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        assert!(saw_scale, "ScaleChanged(1.5) from fractional scale");
        assert_eq!(win.scale_factor(), 1.5);

        // Focus a text field: enable + cursor rect + commit, IME
        // answers with preedit.
        win.set_text_input_rect(Some((100.0, 50.0, 300.0, 36.0)));
        let mut saw_preedit = false;
        for _ in 0..30 {
            match win.next_event(Duration::from_millis(500)) {
                Some(Event::Preedit(Some(comp))) if comp.text == "にほ" => {
                    assert_eq!(comp.cursor, 6);
                    saw_preedit = true;
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        assert!(saw_preedit, "preedit from text-input-v3");

        // Cursor moves (commit 2): IME commits 日本, clears preedit.
        win.set_text_input_rect(Some((101.0, 50.0, 300.0, 36.0)));
        let mut committed = String::new();
        let mut cleared = false;
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..30 {
            let ev = win.next_event(Duration::from_millis(500));
            seen.push(format!("{ev:?}"));
            match ev {
                Some(Event::Text(t)) => committed.push_str(&t),
                Some(Event::Preedit(None)) => cleared = true,
                Some(_) => {}
                None => break,
            }
            if committed == "日本" && cleared {
                break;
            }
        }
        assert_eq!(committed, "日本", "seen={seen:?}");
        assert!(cleared);

        win.set_text_input_rect(None);
        // Present a device-pixel frame (800x600 logical at 150%);
        // viewport destination must be the logical size. (After the
        // text-input sequence: the fake sends close after present.)
        let frame = vec![0xFF203040u32; 1200 * 900];
        win.present(&frame, 1200, 900);
        // Let the fake process disable + viewport messages.
        std::thread::sleep(Duration::from_millis(200));
        drop(win);
        server_thread.join().unwrap();
        let state = state.lock().unwrap();
        assert_eq!(state.viewport_dest, Some((800, 600)));
        assert_eq!(state.ti_cursor_rect, Some((101, 50, 300, 36)));
        assert!(!state.ti_enabled);
        assert_eq!(state.ti_commits, 3);
    }

    #[test]
    fn missing_globals_error() {
        let (client, server) = UnixStream::pair().unwrap();
        let server_thread = std::thread::spawn(move || {
            // Advertise nothing, then answer sync.
            let mut inbuf = Vec::new();
            let mut registry = 0;
            loop {
                if let Some((msg, n)) = decode_message(&inbuf) {
                    inbuf.drain(..n);
                    let mut r = ArgReader::new(&msg.payload);
                    match (msg.object_id, msg.opcode) {
                        (WL_DISPLAY_ID, 1) => registry = r.new_id().unwrap(),
                        (WL_DISPLAY_ID, 0) => {
                            let callback = r.new_id().unwrap();
                            let _ = registry;
                            let mut w = ArgWriter::new();
                            w.uint(0);
                            send_with_fd(
                                &server,
                                &Message::new(callback, 0, w.finish()).to_bytes(),
                                None,
                            )
                            .unwrap();
                            return;
                        }
                        _ => {}
                    }
                    continue;
                }
                let mut buf = [0u8; 4096];
                match recv_chunk(&server, &mut buf) {
                    Ok((0, _)) => return,
                    Ok((n, _)) => inbuf.extend_from_slice(&buf[..n]),
                    Err(_) => return,
                }
            }
        });
        let result = WaylandWindow::from_stream(client, &WindowConfig::default());
        assert!(result.is_err());
        server_thread.join().unwrap();
    }

    #[derive(Default)]
    struct DdState {
        binds: HashMap<String, u32>,
        data_device: u32,
        primary_device: u32,
        surface: u32,
        sources: HashMap<u32, Vec<String>>, // source id -> offered mimes
        selection_bytes: Vec<u8>,
        primary_bytes: Vec<u8>,
        drag_bytes: Vec<u8>,
        drag_started: bool,
        accepted_mime: Option<String>,
        finished_offers: usize,
    }

    #[test]
    fn mock_compositor_data_device() {
        use std::io::Read;
        let (client, server) = UnixStream::pair().unwrap();
        let state = Arc::new(Mutex::new(DdState::default()));
        let fake_state = state.clone();
        let server_thread = std::thread::spawn(move || {
            let stream = server;
            let mut inbuf: Vec<u8> = Vec::new();
            let mut fds: VecDeque<RawFd> = VecDeque::new();
            let mut registry = 0u32;
            let mut seat = 0u32;
            let mut xdg_surface = 0u32;
            let mut toplevel = 0u32;
            let mut configured = false;
            let send = |stream: &UnixStream, msg: &Message| {
                send_with_fd(stream, &msg.to_bytes(), None).unwrap();
            };
            let read_pipe_async = |fd: RawFd, slot: fn(&mut DdState) -> &mut Vec<u8>| {
                let state = fake_state.clone();
                std::thread::spawn(move || {
                    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                    let mut bytes = Vec::new();
                    let _ = file.read_to_end(&mut bytes);
                    *slot(&mut state.lock().unwrap()) = bytes;
                });
            };
            loop {
                let msg = loop {
                    if let Some((msg, n)) = decode_message(&inbuf) {
                        inbuf.drain(..n);
                        break msg;
                    }
                    if !poll_readable(&stream, Duration::from_secs(5)) {
                        return;
                    }
                    let mut buf = [0u8; 8192];
                    match recv_chunk(&stream, &mut buf) {
                        Ok((0, _)) => return,
                        Ok((n, got)) => {
                            inbuf.extend_from_slice(&buf[..n]);
                            fds.extend(got);
                        }
                        Err(_) => return,
                    }
                };
                let mut r = ArgReader::new(&msg.payload);
                let (data_device, primary_device, surface) = {
                    let st = fake_state.lock().unwrap();
                    (st.data_device, st.primary_device, st.surface)
                };
                let binds = fake_state.lock().unwrap().binds.clone();
                let id_of = |iface: &str| binds.get(iface).copied().unwrap_or(0);
                match (msg.object_id, msg.opcode) {
                    (WL_DISPLAY_ID, 1) => {
                        registry = r.new_id().unwrap();
                        for (name, iface, version) in [
                            (1, "wl_compositor", 4),
                            (2, "wl_shm", 1),
                            (3, "wl_seat", 5),
                            (4, "xdg_wm_base", 5),
                            (5, "wl_data_device_manager", 3),
                            (6, "zwp_primary_selection_device_manager_v1", 1),
                        ] {
                            let mut w = ArgWriter::new();
                            w.uint(name);
                            w.string(Some(iface));
                            w.uint(version);
                            send(&stream, &Message::new(registry, 0, w.finish()));
                        }
                    }
                    (WL_DISPLAY_ID, 0) => {
                        let callback = r.new_id().unwrap();
                        let mut w = ArgWriter::new();
                        w.uint(0);
                        send(&stream, &Message::new(callback, 0, w.finish()));
                    }
                    (id, 0) if id == registry && registry != 0 => {
                        let _name = r.uint().unwrap();
                        let interface = r.string().unwrap().unwrap();
                        let _version = r.uint().unwrap();
                        let new_id = r.new_id().unwrap();
                        fake_state
                            .lock()
                            .unwrap()
                            .binds
                            .insert(interface.clone(), new_id);
                        if interface == "wl_seat" {
                            seat = new_id;
                            let mut w = ArgWriter::new();
                            w.uint(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD);
                            send(
                                &stream,
                                &Message::new(new_id, op::SEAT_EVENT_CAPABILITIES, w.finish()),
                            );
                        }
                    }
                    (id, op::DDM_GET_DATA_DEVICE) if id == id_of("wl_data_device_manager") => {
                        let device = r.new_id().unwrap();
                        let _seat = r.object().unwrap();
                        fake_state.lock().unwrap().data_device = device;
                        // Proactively offer a selection.
                        let offer = 0xff00_0001;
                        let mut w = ArgWriter::new();
                        w.new_id(offer);
                        send(
                            &stream,
                            &Message::new(device, op::DATA_DEVICE_EVENT_DATA_OFFER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.string(Some("text/plain;charset=utf-8"));
                        send(
                            &stream,
                            &Message::new(offer, op::DATA_OFFER_EVENT_OFFER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.object(offer);
                        send(
                            &stream,
                            &Message::new(device, op::DATA_DEVICE_EVENT_SELECTION, w.finish()),
                        );
                    }
                    (id, op::PSM_GET_DEVICE)
                        if id == id_of("zwp_primary_selection_device_manager_v1") =>
                    {
                        let device = r.new_id().unwrap();
                        let _seat = r.object().unwrap();
                        fake_state.lock().unwrap().primary_device = device;
                        let offer = 0xff00_0002;
                        let mut w = ArgWriter::new();
                        w.new_id(offer);
                        send(
                            &stream,
                            &Message::new(device, op::PRIMARY_DEVICE_EVENT_DATA_OFFER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.string(Some("text/plain;charset=utf-8"));
                        send(
                            &stream,
                            &Message::new(offer, op::PRIMARY_OFFER_EVENT_OFFER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.object(offer);
                        send(
                            &stream,
                            &Message::new(device, op::PRIMARY_DEVICE_EVENT_SELECTION, w.finish()),
                        );
                    }
                    (id, op::DDM_CREATE_DATA_SOURCE) if id == id_of("wl_data_device_manager") => {
                        let source = r.new_id().unwrap();
                        fake_state
                            .lock()
                            .unwrap()
                            .sources
                            .insert(source, Vec::new());
                    }
                    (id, op::PSM_CREATE_SOURCE)
                        if id == id_of("zwp_primary_selection_device_manager_v1") =>
                    {
                        let source = r.new_id().unwrap();
                        fake_state
                            .lock()
                            .unwrap()
                            .sources
                            .insert(source, Vec::new());
                    }
                    (id, 0) if fake_state.lock().unwrap().sources.contains_key(&id) => {
                        // data_source.offer / primary_source.offer
                        if let Some(Some(mime)) = r.string() {
                            fake_state
                                .lock()
                                .unwrap()
                                .sources
                                .get_mut(&id)
                                .unwrap()
                                .push(mime);
                        }
                    }
                    (id, op::DATA_DEVICE_SET_SELECTION) if id == data_device && id != 0 => {
                        let source = r.object().unwrap();
                        let _serial = r.uint().unwrap();
                        // Ask the client to send its clipboard over a pipe.
                        let mut pipe = [0 as c_int; 2];
                        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
                        let mut w = ArgWriter::new();
                        w.string(Some("text/plain;charset=utf-8"));
                        send_with_fd(
                            &stream,
                            &Message::new(source, op::DATA_SOURCE_EVENT_SEND, w.finish())
                                .to_bytes(),
                            Some(pipe[1]),
                        )
                        .unwrap();
                        unsafe { close(pipe[1]) };
                        read_pipe_async(pipe[0], |st| &mut st.selection_bytes);
                    }
                    (id, op::PRIMARY_DEVICE_SET_SELECTION) if id == primary_device && id != 0 => {
                        let source = r.object().unwrap();
                        let _serial = r.uint().unwrap();
                        let mut pipe = [0 as c_int; 2];
                        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
                        let mut w = ArgWriter::new();
                        w.string(Some("text/plain;charset=utf-8"));
                        send_with_fd(
                            &stream,
                            &Message::new(source, op::PRIMARY_SOURCE_EVENT_SEND, w.finish())
                                .to_bytes(),
                            Some(pipe[1]),
                        )
                        .unwrap();
                        unsafe { close(pipe[1]) };
                        read_pipe_async(pipe[0], |st| &mut st.primary_bytes);
                        // Then simulate an incoming drag + drop.
                        let offer = 0xff00_0003;
                        let mut w = ArgWriter::new();
                        w.new_id(offer);
                        send(
                            &stream,
                            &Message::new(
                                data_device,
                                op::DATA_DEVICE_EVENT_DATA_OFFER,
                                w.finish(),
                            ),
                        );
                        let mut w = ArgWriter::new();
                        w.string(Some("text/uri-list"));
                        send(
                            &stream,
                            &Message::new(offer, op::DATA_OFFER_EVENT_OFFER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.uint(9); // serial
                        w.object(surface);
                        w.fixed(Fixed::from_int(10));
                        w.fixed(Fixed::from_int(20));
                        w.object(offer);
                        send(
                            &stream,
                            &Message::new(data_device, op::DATA_DEVICE_EVENT_ENTER, w.finish()),
                        );
                        let mut w = ArgWriter::new();
                        w.uint(100);
                        w.fixed(Fixed::from_int(30));
                        w.fixed(Fixed::from_int(40));
                        send(
                            &stream,
                            &Message::new(data_device, op::DATA_DEVICE_EVENT_MOTION, w.finish()),
                        );
                        send(
                            &stream,
                            &Message::new(data_device, op::DATA_DEVICE_EVENT_DROP, Vec::new()),
                        );
                    }
                    (id, op::DATA_DEVICE_START_DRAG) if id == data_device && id != 0 => {
                        let source = r.object().unwrap();
                        let _origin = r.object().unwrap();
                        let _icon = r.object().unwrap();
                        let _serial = r.uint().unwrap();
                        fake_state.lock().unwrap().drag_started = true;
                        let mut pipe = [0 as c_int; 2];
                        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
                        let mut w = ArgWriter::new();
                        w.string(Some("text/uri-list"));
                        send_with_fd(
                            &stream,
                            &Message::new(source, op::DATA_SOURCE_EVENT_SEND, w.finish())
                                .to_bytes(),
                            Some(pipe[1]),
                        )
                        .unwrap();
                        unsafe { close(pipe[1]) };
                        read_pipe_async(pipe[0], |st| &mut st.drag_bytes);
                        send(
                            &stream,
                            &Message::new(source, op::DATA_SOURCE_EVENT_DND_FINISHED, Vec::new()),
                        );
                    }
                    (0xff00_0001, op::DATA_OFFER_RECEIVE)
                    | (0xff00_0002, op::PRIMARY_OFFER_RECEIVE)
                    | (0xff00_0003, op::DATA_OFFER_RECEIVE) => {
                        let _mime = r.string().unwrap().unwrap();
                        let fd = fds.pop_front().expect("receive fd");
                        let content: &[u8] = match msg.object_id {
                            0xff00_0001 => b"clipboard-from-compositor",
                            0xff00_0002 => b"primary-from-compositor",
                            _ => b"file:///tmp/dropped%20file.txt\r\n",
                        };
                        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                        file.write_all(content).unwrap();
                    }
                    (0xff00_0003, op::DATA_OFFER_ACCEPT) => {
                        let _serial = r.uint().unwrap();
                        fake_state.lock().unwrap().accepted_mime = r.string().unwrap();
                    }
                    (0xff00_0003, op::DATA_OFFER_FINISH) => {
                        fake_state.lock().unwrap().finished_offers += 1;
                    }
                    (id, op::COMPOSITOR_CREATE_SURFACE) if id == id_of("wl_compositor") => {
                        let surface_id = r.new_id().unwrap();
                        fake_state.lock().unwrap().surface = surface_id;
                    }
                    (id, op::WM_BASE_GET_XDG_SURFACE) if id == id_of("xdg_wm_base") => {
                        xdg_surface = r.new_id().unwrap();
                        let _surface = r.object().unwrap();
                    }
                    (id, op::XDG_SURFACE_GET_TOPLEVEL) if id == xdg_surface && id != 0 => {
                        toplevel = r.new_id().unwrap();
                    }
                    (id, op::SURFACE_COMMIT) if id == surface && id != 0 => {
                        if !configured {
                            configured = true;
                            let mut w = ArgWriter::new();
                            w.int(800);
                            w.int(600);
                            w.array(&[]);
                            send(
                                &stream,
                                &Message::new(toplevel, op::TOPLEVEL_EVENT_CONFIGURE, w.finish()),
                            );
                            let mut w = ArgWriter::new();
                            w.uint(42);
                            send(
                                &stream,
                                &Message::new(
                                    xdg_surface,
                                    op::XDG_SURFACE_EVENT_CONFIGURE,
                                    w.finish(),
                                ),
                            );
                        }
                    }
                    _ => {
                        let _ = seat;
                    }
                }
            }
        });

        let mut win = WaylandWindow::from_stream(client, &WindowConfig::default()).unwrap();
        let wait_event = |win: &mut WaylandWindow| -> Event {
            for _ in 0..40 {
                match win.next_event(Duration::from_millis(250)) {
                    Some(e @ Event::PasteText(_)) => return e,
                    Some(_) => {}
                    None => {}
                }
            }
            panic!("timed out waiting for event");
        };
        // Pump the client while waiting: send events are dispatched
        // from next_event. Stash a DropFiles if it arrives meanwhile
        // (the fake sends the drop right after the primary selection).
        let stashed_drop: Arc<Mutex<Option<(Vec<PathBuf>, i32, i32)>>> = Arc::new(Mutex::new(None));
        // Deadline-based, not iteration-counted: 100 pumps of
        // 20 ms is exactly the client's 2 s pending-drop-finish
        // fallback, so an iteration budget raced that timer
        // (and a starved mock-compositor thread under CI load
        // could burn the budget before reading the finish).
        let wait_until = |win: &mut WaylandWindow, what: &str, check: &dyn Fn(&DdState) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if check(&state.lock().unwrap()) {
                    return;
                }
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                if let Some(Event::DropFiles { paths, x, y, .. }) =
                    win.next_event(Duration::from_millis(20))
                {
                    *stashed_drop.lock().unwrap() = Some((paths, x, y));
                }
            }
        };

        // Receive selection + primary from compositor offers.
        win.request_clipboard_text();
        assert_eq!(
            wait_event(&mut win),
            Event::PasteText("clipboard-from-compositor".into())
        );
        win.request_primary_text();
        assert_eq!(
            wait_event(&mut win),
            Event::PasteText("primary-from-compositor".into())
        );

        // Own the clipboard; compositor pulls it over a pipe.
        win.set_clipboard_text("hello clipboard".into());
        wait_until(&mut win, "selection send", &|st| {
            st.selection_bytes == b"hello clipboard"
        });

        // Own primary; that also triggers the fake's incoming drop.
        win.set_primary_text("hello primary".into());
        wait_until(&mut win, "primary send", &|st| {
            st.primary_bytes == b"hello primary"
        });
        let mut dropped = stashed_drop.lock().unwrap().take();
        for _ in 0..40 {
            if dropped.is_some() {
                break;
            }
            match win.next_event(Duration::from_millis(250)) {
                Some(Event::DropFiles { paths, x, y, .. }) => {
                    dropped = Some((paths, x, y));
                    break;
                }
                Some(_) => {}
                None => {}
            }
        }
        let (paths, x, y) = dropped.expect("drop delivered");
        assert_eq!(paths, vec![PathBuf::from("/tmp/dropped file.txt")]);
        assert_eq!((x, y), (30, 40));
        // Finish is held until the app confirms its drop plan;
        // confirm like a real app instead of relying on the
        // client's 2 s unconfirmed-drop fallback timer.
        win.confirm_external_drop(true);
        wait_until(&mut win, "offer accept+finish", &|st| {
            st.accepted_mime.as_deref() == Some("text/uri-list") && st.finished_offers == 1
        });

        // Drag out: compositor pulls uri-list, then dnd_finished.
        assert!(win.file_drag_support().is_supported());
        let outcome = win.start_file_drag(&[PathBuf::from("/tmp/dragged.txt")]);
        assert!(outcome.started(), "drag out should start: {outcome:?}");
        // Empty drags are rejected, not "unsupported".
        assert!(matches!(
            win.start_file_drag(&[]),
            dnd::DragStartOutcome::Rejected { .. }
        ));
        let mut finished = None;
        for _ in 0..40 {
            match win.next_event(Duration::from_millis(250)) {
                Some(Event::DragFinished { accepted }) => {
                    finished = Some(accepted);
                    break;
                }
                Some(_) => {}
                None => {}
            }
        }
        assert_eq!(finished, Some(true));
        wait_until(&mut win, "drag send", &|st| {
            st.drag_started && st.drag_bytes == b"file:///tmp/dragged.txt\r\n"
        });

        drop(win);
        server_thread.join().unwrap();
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_keymap_levels_and_duplicates_exact() {
        // Pin: canonical compositor keymap still translates.
        let km = Keymap::parse(
            "xkb_keycodes {\n <AC01> = 38;\n};\nxkb_symbols {\n key <AC01> { [ q, Q ] };\n};",
        );
        assert_eq!(translate_key(&km, 30, false, false), Key::Char('q'));
        assert_eq!(translate_key(&km, 30, true, false), Key::Char('Q'));
        // An empty first level is NoSymbol at level 0, not a
        // shift that promotes Q to the unshifted level.
        let km = Keymap::parse("<AC01> = 38;\nkey <AC01> { [ , Q ] };");
        assert_ne!(translate_key(&km, 30, false, false), Key::Char('Q'));
        assert_eq!(translate_key(&km, 30, true, false), Key::Char('Q'));
        // Appended duplicates must not override the first
        // keycode or symbol definition.
        let km = Keymap::parse(
            "<AC01> = 38;\n<AC01> = 39;\nkey <AC01> { [ q, Q ] };\nkey <AC01> { [ x, X ] };",
        );
        assert_eq!(translate_key(&km, 30, false, false), Key::Char('q'));
        assert_ne!(translate_key(&km, 31, false, false), Key::Char('q'));
        // Non-canonical codes / trailing junk / format-spoofed
        // symbol names mint no mapping.
        for text in [
            "<AC01> = 038;\nkey <AC01> { [ q, Q ] };",
            "<AC01> = 38;;\nkey <AC01> { [ q, Q ] };",
            "<AC01> = 0;\nkey <AC01> { [ q, Q ] };",
            "<AC01> = 38;\nkey <AC01> { [ q, Q ] }",
            "<AC01> = 38;\nkey <AC01> { [ q, Q ] }; junk",
            "<AC01> = 38;\nkey <AC01> { [ q\u{034f}, Q ] };",
            "<AC 01> = 38;\nkey <AC 01> { [ q, Q ] };",
        ] {
            let km = Keymap::parse(text);
            assert_ne!(
                translate_key(&km, 30, false, false),
                Key::Char('q'),
                "{text:?} must mint no q mapping"
            );
        }
    }
}

#[cfg(test)]
mod proof165_tests {
    use super::*;
    #[test]
    fn proof165_keymap_symbol_prefix_junk_not_repaired() {
        let good = "<AC01> = 38;\nkey <AC01> { symbols[Group1]= [ q, Q ] };";
        assert_eq!(Keymap::parse(good).symbol(30, 0), Some("q"));
        for bad in [
            "<AC01> = 38;\nkey <AC01> { evil [ q, Q ] };",
            "<AC01> = 38;\nkey <AC01> { [ x ] [ q, Q ] };",
            "<AC01> = 38;\nkey <AC01> { symbols[Group1]= [ q ], [ x ] };",
        ] {
            assert_eq!(Keymap::parse(bad).symbol(30, 0), None, "{bad}");
        }
    }
}
